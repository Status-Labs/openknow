package server

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Status-Labs/openknow/internal/render"
	"github.com/Status-Labs/openknow/internal/trace"
)

//go:embed pages.html.tmpl
var pagesTmpl string

//go:embed docs.html.tmpl
var docsTmpl string

//go:embed pages.css
var pagesCSS string

// pageData is the view model for every server page.
type pageData struct {
	Title     string
	Nonce     string
	CSS       template.CSS
	Wide      bool
	Session   *session
	Next      string
	Email     string
	Token     string
	Error     string
	Status    int
	Heading   string
	Message   string
	Traces    []traceRow
	Tokens    []apiToken
	NewToken  string
	CanUpload bool
	Team      bool // member or admin: sees the whole team's traces
	ServerURL string
	Owner     string // home: only this person's traces
	Dashboard *dashboardView
}

type pages struct {
	byName map[string]*template.Template
}

func newPages() *pages {
	funcs := template.FuncMap{
		"iso":         func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"date":        func(t time.Time) string { return t.UTC().Format("Jan 2, 2006 15:04 UTC") },
		"day":         func(t time.Time) string { return t.UTC().Format("Jan 2, 2006") },
		"commas":      commas,
		"plural":      plural,
		"themeJS":     render.ThemeJS,
		"themePicker": render.ThemePicker,
	}
	base := template.Must(template.New("pages").Funcs(funcs).Parse(pagesTmpl + docsTmpl + dashboardTmpl))
	p := &pages{byName: map[string]*template.Template{}}
	for _, name := range []string{"login", "sent", "confirm", "expired", "home", "dashboard", "tokens", "docs", "error"} {
		t := template.Must(base.Clone())
		template.Must(t.New("body").Parse(`{{template "` + name + `-body" .}}`))
		p.byName[name] = t
	}
	return p
}

var css = render.ServerCSS() + template.CSS(pagesCSS+dashboardCSS)

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, d pageData) {
	d.Nonce = nonceFrom(r)
	d.CSS = css
	if d.Next == "" {
		d.Next = "/"
	}
	var buf bytes.Buffer
	if err := s.pages.byName[name].ExecuteTemplate(&buf, "layout", d); err != nil {
		s.log.Error("render page", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes()) //nolint:errcheck
}

func (s *Server) errorPage(w http.ResponseWriter, r *http.Request, sess *session, status int, heading, msg string) {
	s.render(w, r, status, "error", pageData{
		Title: heading, Session: sess, Status: status, Heading: heading, Message: msg,
	})
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request, sess *session) {
	s.errorPage(w, r, sess, http.StatusNotFound, "Nothing to see here",
		"This page doesn't exist, or it hasn't been shared with you.")
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request, sess *session) {
	if sess == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	owner := normalizeEmail(r.URL.Query().Get("owner"))
	traces, err := s.db.VisibleTraces(r.Context(), sess.Email, owner, 100)
	if err != nil {
		s.log.Error("list traces", "err", err)
		s.errorPage(w, r, sess, http.StatusInternalServerError, "Something went wrong", "Please try again in a moment.")
		return
	}
	s.render(w, r, http.StatusOK, "home", pageData{
		Title: "Traces", Wide: true, Session: sess, Traces: traces, Owner: owner,
		CanUpload: canUpload(sess.Role), Team: isTeam(sess.Role), ServerURL: s.cfg.BaseURL.String(),
	})
}

// handleDocs shows the user guide. It is public, so it must not depend on
// anything private.
func (s *Server) handleDocs(w http.ResponseWriter, r *http.Request, sess *session) {
	s.render(w, r, http.StatusOK, "docs", pageData{
		Title: "Docs", Wide: true, Session: sess, ServerURL: s.cfg.BaseURL.String(),
	})
}

// handleTrace shows a trace to its owner or a granted reader. Everyone else,
// including for revoked or unknown traces, gets the same 404.
func (s *Server) handleTrace(w http.ResponseWriter, r *http.Request, sess *session) {
	id := r.PathValue("id")
	if sess == nil {
		http.Redirect(w, r, "/login?next="+template.URLQueryEscaper("/t/"+id), http.StatusSeeOther)
		return
	}
	ctx := r.Context()
	row, err := s.db.ViewableTrace(ctx, id, sess.Email)
	if errors.Is(err, errNotFound) {
		s.notFound(w, r, sess)
		return
	}
	if err != nil {
		s.log.Error("load trace", "err", err)
		s.errorPage(w, r, sess, http.StatusInternalServerError, "Something went wrong", "Please try again in a moment.")
		return
	}
	rev := row.CurrentRev
	if q := r.URL.Query().Get("rev"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n < 1 || n > row.CurrentRev {
			s.notFound(w, r, sess)
			return
		}
		rev = n
	}

	t, err := s.loadRevision(r, id, rev)
	if err != nil {
		s.log.Error("load revision", "err", err, "rev", rev)
		s.errorPage(w, r, sess, http.StatusBadGateway, "Couldn't load this trace", "Storage didn't respond. Please try again.")
		return
	}
	revs, err := s.db.Revisions(ctx, id)
	if err != nil {
		s.log.Error("list revisions", "err", err)
	}
	picker := make([]render.Revision, 0, len(revs))
	for _, v := range revs {
		picker = append(picker, render.Revision{Rev: v.Rev, Messages: v.Messages, At: v.CreatedAt})
	}
	var readers []string
	if row.OwnerEmail == sess.Email {
		if readers, err = s.db.Readers(ctx, id); err != nil {
			s.log.Error("list readers", "err", err)
		}
	}
	page, err := render.HTML(render.Page{Trace: t, Nonce: nonceFrom(r), Viewer: sess.Email, CSRF: sess.CSRF, Team: sess.Team(),
		Revisions: picker, Readers: readers, Now: s.now()})
	if err != nil {
		s.log.Error("render trace", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(page) //nolint:errcheck
}

// handleReaderRemove takes one reader off the signed-in owner's trace.
func (s *Server) handleReaderRemove(w http.ResponseWriter, r *http.Request, sess *session) {
	id := r.PathValue("id")
	if sess == nil {
		http.Redirect(w, r, "/login?next="+template.URLQueryEscaper("/t/"+id), http.StatusSeeOther)
		return
	}
	_, err := s.db.UpdateGrants(r.Context(), id, sess.Email, nil, []string{normalizeEmail(r.PostForm.Get("email"))})
	switch {
	case errors.Is(err, errNotFound), errors.Is(err, errRevoked):
		s.notFound(w, r, sess)
	case err != nil:
		s.log.Error("remove reader", "err", err)
		s.errorPage(w, r, sess, http.StatusInternalServerError, "Something went wrong", "They may still be able to read this session. Please try again in a moment.")
	default:
		http.Redirect(w, r, "/t/"+id, http.StatusSeeOther)
	}
}

func (s *Server) loadRevision(r *http.Request, id string, rev int) (*trace.Trace, error) {
	if t := s.cache.get(id, rev); t != nil {
		return t, nil
	}
	key, err := s.db.RevisionKey(r.Context(), id, rev)
	if err != nil {
		return nil, err
	}
	data, err := s.objects.Get(r.Context(), key)
	if err != nil {
		return nil, err
	}
	var t trace.Trace
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, err
	}
	s.cache.put(id, rev, &t)
	return &t, nil
}

// traceCache keeps recently viewed revisions in memory. Revisions are
// immutable, so entries never go stale; access is still checked per request.
type traceCache struct {
	mu    sync.Mutex
	max   int
	order []string
	items map[string]*trace.Trace
}

func newTraceCache(max int) *traceCache {
	return &traceCache{max: max, items: map[string]*trace.Trace{}}
}

func cacheKey(id string, rev int) string { return id + "/" + strconv.Itoa(rev) }

func (c *traceCache) get(id string, rev int) *trace.Trace {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.items[cacheKey(id, rev)]
}

func (c *traceCache) put(id string, rev int, t *trace.Trace) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := cacheKey(id, rev)
	if _, ok := c.items[k]; ok {
		return
	}
	if len(c.order) >= c.max {
		delete(c.items, c.order[0])
		c.order = c.order[1:]
	}
	c.order = append(c.order, k)
	c.items[k] = t
}
