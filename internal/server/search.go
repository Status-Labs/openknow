package server

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/Status-Labs/openknow/internal/api"
	"github.com/Status-Labs/openknow/internal/trace"
)

const (
	maxQueryBytes = 500
	maxQueryTerms = 16
	excerptBytes  = 300

	// What one read returns, so that it fits in an agent's context.
	readBytes       = 30_000
	readTextBytes   = 4_000 // of one message, when several are shown
	readInputBytes  = 1_000
	readOutputBytes = 1_500
	findBytes       = 5_000 // of one message that matches a search
)

// queryTerm is one word or "quoted phrase" someone searched for.
type queryTerm struct {
	text string // lowercase
	sql  string // a tsquery
	re   *regexp.Regexp
}

// searchQuery is what someone typed, ready to match against the index and against text.
type searchQuery struct {
	terms   []queryTerm
	exclude []string // tsqueries, from -word
}

// minMatch is how many terms a result needs. All of them would be too strict for
// the long queries agents write.
func (q *searchQuery) minMatch() int { return (2*len(q.terms) + 2) / 3 }

func (q *searchQuery) list() []string {
	out := []string{}
	for _, t := range q.terms {
		out = append(out, t.sql)
	}
	return out
}

func orQueries(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return "(" + strings.Join(list, ") | (") + ")"
}

var queryPartRe = regexp.MustCompile(`(-?)(?:"([^"]*)"|([^\s"]+))`)

// ParseQuery splits a query into terms. The index keeps words as they were
// written, so other forms of a word are found by the start they share: "timeouts"
// becomes timeouts or timeout*. Common words such as "the" are left out, unless
// there's nothing else.
func (d *DB) ParseQuery(ctx context.Context, s string) (*searchQuery, error) {
	type part struct {
		text            string
		phrase, exclude bool
	}
	var parts []part
	for _, m := range queryPartRe.FindAllStringSubmatch(trace.CleanText(strings.ToLower(s)), -1) {
		p := part{text: strings.TrimSpace(m[2] + m[3]), phrase: m[2] != "", exclude: m[1] != ""}
		if p.text != "" && !slices.Contains(parts, p) {
			parts = append(parts, p)
		}
	}
	texts := make([]string, len(parts))
	for i, p := range parts {
		texts[i] = p.text
	}
	rows, err := d.pool.Query(ctx, `SELECT phraseto_tsquery('simple', w)::text, coalesce(ts_lexize('english_stem', w), '{""}')
		FROM unnest($1::text[]) WITH ORDINALITY AS u(w, n) ORDER BY n`, texts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	q := &searchQuery{}
	var common []queryTerm
	for i := 0; rows.Next(); i++ {
		var exact string
		var stems []string
		if err := rows.Scan(&exact, &stems); err != nil {
			return nil, err
		}
		if exact == "" {
			continue // only punctuation
		}
		p := parts[i]
		if p.exclude {
			q.exclude = append(q.exclude, exact)
			continue
		}
		t := queryTerm{text: p.text, sql: exact, re: wordRe(p.text, "")}
		if !p.phrase && isWord(p.text) {
			if len(stems) == 0 {
				common = append(common, t)
				continue
			}
			if stem := stems[0]; len(stem) >= 4 && isWord(stem) {
				t.sql += " | " + stem + ":*"
				if base, ok := strings.CutSuffix(stem, "i"); ok { // retries, retri, retry
					t.sql += " | " + base + "y"
				}
				t.re = wordRe(p.text, stem)
			}
		}
		q.terms = append(q.terms, t)
	}
	if len(q.terms) == 0 {
		q.terms = common
	}
	q.terms = q.terms[:min(len(q.terms), maxQueryTerms)]
	return q, rows.Err()
}

func isWord(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 'a' || r > 'z' })
}

// wordRe finds a term in text, about where the index would.
func wordRe(text, stem string) *regexp.Regexp {
	words := strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	for i, w := range words {
		words[i] = regexp.QuoteMeta(w)
	}
	alt := strings.Join(words, `[^\pL\pN]+`) + `(?:[^\pL\pN]|$)`
	if stem != "" {
		alt += "|" + stem
		if base, ok := strings.CutSuffix(stem, "i"); ok {
			alt += "|" + base + `y(?:[^\pL\pN]|$)`
		}
	}
	return regexp.MustCompile(`(?i)(?:^|[^\pL\pN])(?:` + alt + `)`)
}

// match says how well a text fits a query: near is the most terms found close
// together, starting at byte at, and total is how many it has anywhere.
type match struct{ near, total, at int }

func (m match) better(o match) bool {
	return m.near > o.near || m.near == o.near && m.total > o.total
}

func (q *searchQuery) match(s string) match {
	type pos struct{ at, term int }
	var all []pos
	var m match
	for i, t := range q.terms {
		found := t.re.FindAllStringIndex(s, 200)
		for _, f := range found {
			all = append(all, pos{f[0], i})
		}
		if len(found) > 0 {
			m.total++
		}
	}
	slices.SortFunc(all, func(a, b pos) int { return a.at - b.at })
	count := make([]int, len(q.terms)) // of each term between start and the current one
	near, start := 0, 0
	for _, p := range all {
		if count[p.term]++; count[p.term] == 1 {
			near++
		}
		for p.at-all[start].at > excerptBytes/2 {
			if count[all[start].term]--; count[all[start].term] == 0 {
				near--
			}
			start++
		}
		if near > m.near {
			m.near, m.at = near, all[start].at
		}
	}
	return m
}

// window cuts s to about limit bytes that include position at.
func window(s string, at, limit int) string {
	if len(s) <= limit {
		return s
	}
	start := max(0, min(at-limit/4, len(s)-limit))
	end := start + limit
	for start > 0 && !utf8.RuneStart(s[start]) {
		start--
	}
	for end < len(s) && !utf8.RuneStart(s[end]) {
		end--
	}
	out := s[start:end]
	if start > 0 {
		out = "…" + out
	}
	if end < len(s) {
		out += "…"
	}
	return out
}

// excerpt returns the message that matches best and the text around the match. What
// was said wins over what tools printed, unless that fits better.
func (q *searchQuery) excerpt(t *trace.Trace) (best match, msg int, text string) {
	try := func(n int, s string) {
		if m := q.match(s); m.better(best) {
			best, msg, text = m, n, s
		}
	}
	for i, m := range t.Messages {
		try(i+1, m.Text)
	}
	for i, m := range t.Messages {
		for _, tool := range m.Tools {
			try(i+1, toolInput(tool))
			try(i+1, tool.Output)
		}
	}
	return best, msg, strings.Join(strings.Fields(window(text, best.at, excerptBytes)), " ")
}

// inputKeys are the tool arguments worth searching and reading.
var inputKeys = []string{"command", "filePath", "file_path", "path", "pattern", "url", "query", "description"}

func toolInput(tool trace.Tool) string {
	if s, ok := tool.Input.(string); ok {
		return s
	}
	in, _ := tool.Input.(map[string]any)
	var out []string
	for _, k := range inputKeys {
		if v, ok := in[k].(string); ok && v != "" {
			out = append(out, v)
		}
	}
	return strings.Join(out, "\n")
}

// apiReader reports whether u may search and read through the API. Bot tokens were
// made for uploading and sit in CI systems, so they can't.
func apiReader(w http.ResponseWriter, u *apiUser) bool {
	if u.Kind == KindBot {
		writeJSONError(w, http.StatusForbidden, "bots can share, but can't search or read")
		return false
	}
	return true
}

// handleSearch is a POST so that what people search for stays out of request logs.
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request, u *apiUser) {
	if !apiReader(w, u) {
		return
	}
	var req api.SearchRequest
	if err := readJSON(w, r, &req, 64<<10); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch {
	case strings.TrimSpace(req.Query) == "":
		writeJSONError(w, http.StatusBadRequest, "say what to search for")
		return
	case len(req.Query) > maxQueryBytes:
		writeJSONError(w, http.StatusBadRequest, "that's too long to search for; use a few distinctive words")
		return
	case req.Kind != "" && req.Kind != "notes" && req.Kind != "sessions":
		writeJSONError(w, http.StatusBadRequest, "kind is notes or sessions")
		return
	}
	limit := 5
	if req.Limit > 0 {
		limit = min(req.Limit, 10)
	}
	q, err := s.db.ParseQuery(r.Context(), req.Query)
	var rows []traceRow
	if err == nil {
		rows, err = s.db.VisibleTraces(r.Context(), u.Email, traceFilter{Kind: req.Kind, search: q}, 2*limit)
	}
	if err != nil {
		s.log.Error("search", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := api.SearchResponse{Words: len(q.terms), Results: make([]api.SearchResult, len(rows))}
	fit := make(map[string]match, len(rows))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4) // sessions can be large
	for i, t := range rows {
		out.Results[i] = api.SearchResult{TraceMeta: s.traceMeta(t, u), Matched: t.Matched}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			full, err := s.loadRevision(r, t.ID, t.CurrentRev)
			if err != nil {
				s.log.Error("load revision for search", "err", err)
				return // still worth listing
			}
			best, msg, text := q.excerpt(full)
			out.Results[i].Message, out.Results[i].Excerpt = msg, text
			mu.Lock()
			fit[t.ID] = best
			mu.Unlock()
		})
	}
	wg.Wait()
	// The index knows which words a long session has, but not whether they have
	// anything to do with each other. Twice as many as asked for were loaded to tell.
	slices.SortStableFunc(out.Results, func(a, b api.SearchResult) int {
		if a.Type == "session" != (b.Type == "session") {
			if a.Type == "session" {
				return 1
			}
			return -1
		}
		return cmp.Or(fit[b.ID].near-fit[a.ID].near, b.Matched-a.Matched)
	})
	out.Results = out.Results[:min(len(out.Results), limit)]
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) traceMeta(t traceRow, u *apiUser) api.TraceMeta {
	m := api.TraceMeta{
		ID: t.ID, URL: s.url("/t/" + t.ID), Type: "session", Title: t.Title, Agent: t.Agent, Project: path.Base(t.Cwd),
		Owner: t.OwnerEmail, Mine: t.OwnerEmail == u.Email, Messages: t.Messages, UpdatedAt: t.UpdatedAt,
	}
	if t.NoteType != "" {
		m.Type, m.Agent = t.NoteType, ""
	}
	if t.Cwd == "" {
		m.Project = ""
	}
	return m
}

func (s *Server) handleRead(w http.ResponseWriter, r *http.Request, u *apiUser) {
	if !apiReader(w, u) {
		return
	}
	var req api.ReadRequest
	if err := readJSON(w, r, &req, 64<<10); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Find) > maxQueryBytes || req.From < 0 || req.Message < 0 {
		writeJSONError(w, http.StatusBadRequest, "find is too long, or a message number is negative")
		return
	}
	row, err := s.db.ViewableTrace(r.Context(), r.PathValue("id"), u.Email)
	if s.readError(w, err) {
		return
	}
	t, err := s.loadRevision(r, row.ID, row.CurrentRev)
	if s.readError(w, err) {
		return
	}
	out := api.ReadResponse{TraceMeta: s.traceMeta(*row, u)}
	out.Messages = len(t.Messages)
	switch {
	case req.Message > len(t.Messages) || req.From > len(t.Messages):
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("it has %d messages", len(t.Messages)))
		return
	case t.IsNote():
		out.Parts = []api.Part{{Message: 1, Role: trace.RoleAssistant, Text: t.Messages[0].Text}}
	case req.Message > 0:
		p := messagePart(t, req.Message, nil, readBytes, readBytes)
		p.Text = trace.Truncate(p.Text, readBytes)
		out.Parts = []api.Part{p}
	case strings.TrimSpace(req.Find) != "":
		q, err := s.db.ParseQuery(r.Context(), req.Find)
		if s.readError(w, err) {
			return
		}
		out.Parts, out.Found = findParts(t, q)
	default:
		out.Parts, out.Next = pageParts(t, max(req.From, 1))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) readError(w http.ResponseWriter, err error) bool {
	if err != nil && err != errNotFound { //nolint:errorlint // returned as is
		s.log.Error("read trace", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "couldn't load it; please try again")
		return true
	}
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "there's nothing at that link that you can read")
	}
	return err != nil
}

// messagePart is message n as plain text, with its tool calls. Long pieces are cut
// around what q matches, or else at the end. With q, tool calls that don't match are
// left out.
func messagePart(t *trace.Trace, n int, q *searchQuery, textLimit, outputLimit int) api.Part {
	m := t.Messages[n-1]
	p := api.Part{Message: n, Role: m.Role}
	cut := func(s string, limit int) string {
		if len(s) <= limit {
			return s
		}
		p.Cut = true
		at := 0
		if q != nil {
			at = q.match(s).at
		}
		return window(s, at, limit)
	}
	var b strings.Builder
	b.WriteString(cut(strings.TrimSpace(m.Text), textLimit))
	for _, tool := range m.Tools {
		if q != nil && q.match(tool.Name+"\n"+toolInput(tool)+"\n"+tool.Output).total == 0 {
			p.Cut = true
			continue
		}
		fmt.Fprintf(&b, "\n\n[%s] %s", tool.Name, cut(toolInput(tool), max(readInputBytes, outputLimit/2)))
		if out := strings.TrimSpace(tool.Output); out != "" {
			label := "output"
			if tool.Error {
				label = "failed"
			}
			fmt.Fprintf(&b, "\n[%s] %s", label, cut(out, outputLimit))
		}
	}
	p.Text = strings.TrimSpace(b.String())
	return p
}

// pageParts returns messages from number from on, and where the next page starts,
// or 0 at the end.
func pageParts(t *trace.Trace, from int) (parts []api.Part, next int) {
	size := 0
	for n := from; n <= len(t.Messages); n++ {
		p := messagePart(t, n, nil, readTextBytes, readOutputBytes)
		if p.Text == "" {
			continue
		}
		p = capPart(p, 0, readBytes/2)
		if size += len(p.Text); size > readBytes && len(parts) > 0 {
			return parts, n
		}
		parts = append(parts, p)
	}
	return parts, 0
}

// capPart bounds a message with very many tool calls.
func capPart(p api.Part, at, limit int) api.Part {
	if len(p.Text) > limit {
		p.Text, p.Cut = window(p.Text, at, limit), true
	}
	return p
}

// findParts returns the messages that match q best, in order, and how many match.
func findParts(t *trace.Trace, q *searchQuery) ([]api.Part, int) {
	type hit struct {
		n int
		match
	}
	var hits []hit
	for i, m := range t.Messages {
		var all strings.Builder
		all.WriteString(m.Text)
		for _, tool := range m.Tools {
			all.WriteString("\n" + toolInput(tool) + "\n" + tool.Output)
		}
		if m := q.match(all.String()); m.total > 0 {
			hits = append(hits, hit{i + 1, m})
		}
	}
	slices.SortStableFunc(hits, func(a, b hit) int { return cmp.Or(b.near-a.near, b.total-a.total) })
	parts := []api.Part{}
	size := 0
	for _, h := range hits {
		p := messagePart(t, h.n, q, readOutputBytes, readOutputBytes)
		p = capPart(p, q.match(p.Text).at, findBytes)
		if size += len(p.Text); size > readBytes {
			break
		}
		parts = append(parts, p)
	}
	slices.SortFunc(parts, func(a, b api.Part) int { return a.Message - b.Message })
	return parts, len(hits)
}
