// Package opencode reads sessions from the local OpenCode SQLite database
// (read-only) and converts them to normalized traces.
package opencode

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Status-Labs/openknow/internal/trace"

	_ "modernc.org/sqlite"
)

// Agent is the agent name recorded in traces from this adapter.
const Agent = "opencode"

// Limits on stored string sizes; longer values are truncated with a marker.
const (
	MaxToolInputBytes  = 20_000
	MaxToolOutputBytes = 50_000
	MaxTextBytes       = 200_000
)

// ErrNotFound is returned when no session matches.
var ErrNotFound = errors.New("session not found")

// Session is a summary row for `openknow list`.
type Session struct {
	ID           string
	Title        string
	Cwd          string
	Model        string
	CreatedAt    time.Time
	UpdatedAt    time.Time
	MessageCount int
}

// DBPath returns the OpenCode database path: $OPENCODE_DB, else
// $XDG_DATA_HOME/opencode/opencode.db, else ~/.local/share/opencode/opencode.db.
func DBPath() string {
	if p := os.Getenv("OPENCODE_DB"); p != "" {
		return expandHome(p)
	}
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(expandHome(base), "opencode", "opencode.db")
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, strings.TrimPrefix(p, "~"))
	}
	return p
}

// DB is a read-only handle on the OpenCode database.
type DB struct {
	db   *sql.DB
	path string
}

// Open opens the database at path read-only.
func Open(path string) (*DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("OpenCode database not found at %s (set OPENCODE_DB to override): %w", path, err)
	}
	dsn := (&url.URL{
		Scheme:   "file",
		Path:     path,
		RawQuery: "mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)",
	}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open OpenCode database %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	return &DB{db: db, path: path}, nil
}

// Close closes the database.
func (d *DB) Close() error { return d.db.Close() }

// ListSessions returns top-level sessions, newest first. Sub-agent sessions
// (those with a parent) are skipped.
func (d *DB) ListSessions() ([]Session, error) {
	rows, err := d.db.Query(`
		SELECT s.id, COALESCE(s.title, ''), s.directory, COALESCE(s.model, ''),
		       s.time_created, s.time_updated,
		       (SELECT COUNT(*) FROM session_message m
		         WHERE m.session_id = s.id AND m.type IN ('user', 'assistant'))
		FROM session_v2 s
		WHERE s.parent_id IS NULL
		ORDER BY s.time_updated DESC, s.id`)
	if err != nil {
		return nil, fmt.Errorf("read OpenCode sessions: %w", err)
	}
	defer rows.Close()

	var out []Session
	for rows.Next() {
		var s Session
		var model string
		var created, updated int64
		if err := rows.Scan(&s.ID, &s.Title, &s.Cwd, &model, &created, &updated, &s.MessageCount); err != nil {
			return nil, fmt.Errorf("read OpenCode sessions: %w", err)
		}
		s.Title = titleOrDefault(s.Title)
		s.Model = parseModel(model)
		s.CreatedAt = msToTime(created)
		s.UpdatedAt = msToTime(updated)
		out = append(out, s)
	}
	return out, rows.Err()
}

// FindSession resolves an exact session id or a unique id prefix.
func (d *DB) FindSession(idOrPrefix string) (Session, error) {
	idOrPrefix = strings.TrimSpace(idOrPrefix)
	sessions, err := d.ListSessions()
	if err != nil {
		return Session{}, err
	}
	var matches []Session
	for _, s := range sessions {
		if s.ID == idOrPrefix {
			return s, nil
		}
		if strings.HasPrefix(s.ID, idOrPrefix) {
			matches = append(matches, s)
		}
	}
	switch len(matches) {
	case 0:
		return Session{}, fmt.Errorf("%w: no OpenCode session matches %q (run `openknow list`)", ErrNotFound, idOrPrefix)
	case 1:
		return matches[0], nil
	default:
		ids := make([]string, 0, 5)
		for i, s := range matches {
			if i == 5 {
				break
			}
			ids = append(ids, s.ID)
		}
		return Session{}, fmt.Errorf("session id %q is ambiguous; it matches %d sessions: %s",
			idOrPrefix, len(matches), strings.Join(ids, ", "))
	}
}

// CurrentSession returns the newest session whose directory is dir.
func (d *DB) CurrentSession(dir string) (Session, error) {
	target := realpath(dir)
	sessions, err := d.ListSessions()
	if err != nil {
		return Session{}, err
	}
	for _, s := range sessions {
		if s.Cwd != "" && realpath(s.Cwd) == target {
			return s, nil
		}
	}
	return Session{}, fmt.Errorf("%w: no OpenCode sessions in %s (run `openknow list` or pass a session id)", ErrNotFound, target)
}

func realpath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

type partRow struct {
	typ     string
	data    string
	created int64
}

// LoadSession loads a full session as a normalized trace.
//
// Assistant turns are split at text boundaries so that order is preserved:
// each trace message is a block of text followed by the tool calls that came
// after it. Reasoning, compaction, system and synthetic content is skipped.
func (d *DB) LoadSession(id string) (*trace.Trace, error) {
	var title, dir, model string
	var created, updated int64
	err := d.db.QueryRow(`
		SELECT COALESCE(title, ''), directory, COALESCE(model, ''), time_created, time_updated
		FROM session_v2 WHERE id = ?`, id).Scan(&title, &dir, &model, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if err != nil {
		return nil, fmt.Errorf("load OpenCode session %s: %w", id, err)
	}

	parts, err := d.loadParts(id)
	if err != nil {
		return nil, err
	}

	rows, err := d.db.Query(`
		SELECT id, type, time_created, data FROM session_message
		WHERE session_id = ? AND type IN ('user', 'assistant')
		ORDER BY seq, time_created, id`, id)
	if err != nil {
		return nil, fmt.Errorf("load OpenCode messages for %s: %w", id, err)
	}
	defer rows.Close()

	t := &trace.Trace{
		SchemaVersion: trace.SchemaVersion,
		Agent:         Agent,
		SessionID:     id,
		Title:         cleanText(titleOrDefault(title)),
		Cwd:           cleanText(dir),
		Model:         parseModel(model),
		CreatedAt:     msToTime(created),
		UpdatedAt:     msToTime(updated),
		Messages:      []trace.Message{},
	}

	for rows.Next() {
		var msgID, typ, data string
		var msgCreated int64
		if err := rows.Scan(&msgID, &typ, &msgCreated, &data); err != nil {
			return nil, fmt.Errorf("load OpenCode messages for %s: %w", id, err)
		}
		at := msToTime(msgCreated)
		if at.IsZero() {
			at = t.CreatedAt
		}
		switch typ {
		case "user":
			text := userText(data, parts[msgID])
			if text != "" {
				t.Messages = append(t.Messages, trace.Message{Role: trace.RoleUser, Text: text, CreatedAt: at})
			}
		case "assistant":
			t.Messages = appendAssistant(t.Messages, parts[msgID], at)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load OpenCode messages for %s: %w", id, err)
	}
	return t, nil
}

func (d *DB) loadParts(sessionID string) (map[string][]partRow, error) {
	rows, err := d.db.Query(`
		SELECT message_id, type, data, time_created FROM session_part
		WHERE session_id = ? ORDER BY message_id, ordinal`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("load OpenCode parts for %s: %w", sessionID, err)
	}
	defer rows.Close()
	out := map[string][]partRow{}
	for rows.Next() {
		var msgID string
		var p partRow
		if err := rows.Scan(&msgID, &p.typ, &p.data, &p.created); err != nil {
			return nil, fmt.Errorf("load OpenCode parts for %s: %w", sessionID, err)
		}
		out[msgID] = append(out[msgID], p)
	}
	return out, rows.Err()
}

func userText(data string, parts []partRow) string {
	var msg struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal([]byte(data), &msg)
	if msg.Text != "" {
		return truncate(cleanText(msg.Text), MaxTextBytes)
	}
	var texts []string
	for _, p := range parts {
		var pd struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if json.Unmarshal([]byte(p.data), &pd) == nil && kind(pd.Type, p.typ) == "text" && pd.Text != "" {
			texts = append(texts, pd.Text)
		}
	}
	return truncate(cleanText(strings.Join(texts, "\n\n")), MaxTextBytes)
}

type toolPart struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Text  string `json:"text"`
	State struct {
		Status  string          `json:"status"`
		Input   any             `json:"input"`
		Content json.RawMessage `json:"content"`
		Output  json.RawMessage `json:"output"`
		Error   json.RawMessage `json:"error"`
	} `json:"state"`
}

func appendAssistant(msgs []trace.Message, parts []partRow, at time.Time) []trace.Message {
	// cur is the assistant message receiving tool calls. OpenCode stores each
	// agent step as its own message; tool calls from a step without text are
	// folded into the preceding assistant turn so the thread reads naturally.
	cur := -1
	if n := len(msgs); n > 0 && msgs[n-1].Role == trace.RoleAssistant {
		cur = n - 1
	}
	for _, p := range parts {
		var pd toolPart
		if json.Unmarshal([]byte(p.data), &pd) != nil {
			continue
		}
		switch kind(pd.Type, p.typ) {
		case "text":
			text := truncate(cleanText(pd.Text), MaxTextBytes)
			if strings.TrimSpace(text) == "" {
				continue
			}
			msgs = append(msgs, trace.Message{Role: trace.RoleAssistant, Text: text, CreatedAt: at})
			cur = len(msgs) - 1
		case "tool":
			if cur < 0 {
				msgs = append(msgs, trace.Message{Role: trace.RoleAssistant, CreatedAt: at})
				cur = len(msgs) - 1
			}
			msgs[cur].Tools = append(msgs[cur].Tools, toTool(pd))
		}
		// reasoning and other part types are intentionally not shared
	}
	return msgs
}

func toTool(pd toolPart) trace.Tool {
	name := cleanText(pd.Name)
	if name == "" {
		name = "tool"
	}
	output, isErr := toolOutput(pd)
	return trace.Tool{
		Name:   name,
		Status: pd.State.Status,
		Input:  cleanValue(pd.State.Input),
		Output: truncate(cleanText(output), MaxToolOutputBytes),
		Error:  isErr || pd.State.Status == "error",
	}
}

func toolOutput(pd toolPart) (string, bool) {
	var parts []string
	if len(pd.State.Content) > 0 {
		var items []map[string]any
		var s string
		switch {
		case json.Unmarshal(pd.State.Content, &items) == nil:
			for _, it := range items {
				if txt, ok := it["text"].(string); ok {
					parts = append(parts, txt)
				} else if b, err := json.Marshal(it); err == nil {
					parts = append(parts, string(b))
				}
			}
		case json.Unmarshal(pd.State.Content, &s) == nil:
			parts = append(parts, s)
		default:
			parts = append(parts, string(pd.State.Content))
		}
	}
	if len(pd.State.Output) > 0 && string(pd.State.Output) != "null" {
		var s string
		if json.Unmarshal(pd.State.Output, &s) == nil {
			parts = append(parts, s)
		} else {
			parts = append(parts, string(pd.State.Output))
		}
	}
	isErr := false
	if len(pd.State.Error) > 0 && string(pd.State.Error) != "null" {
		isErr = true
		var s string
		var obj struct {
			Message string `json:"message"`
		}
		switch {
		case json.Unmarshal(pd.State.Error, &s) == nil:
		case json.Unmarshal(pd.State.Error, &obj) == nil && obj.Message != "":
			s = obj.Message
		default:
			s = string(pd.State.Error)
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "\n"), isErr
}

func kind(dataType, rowType string) string {
	if dataType != "" {
		return dataType
	}
	return rowType
}

// cleanValue strips NUL bytes and caps long strings inside decoded JSON.
func cleanValue(v any) any {
	switch x := v.(type) {
	case string:
		return truncate(cleanText(x), MaxToolInputBytes)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = cleanValue(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = cleanValue(item)
		}
		return out
	default:
		return v
	}
}

func cleanText(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return s
}

// truncate caps s at limit bytes on a rune boundary and appends a marker.
func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("\n…[truncated %d bytes]", len(s)-cut)
}

func titleOrDefault(s string) string {
	if strings.TrimSpace(s) == "" {
		return "Untitled session"
	}
	return s
}

func parseModel(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "{") {
		var m struct {
			ID         string `json:"id"`
			ModelID    string `json:"modelID"`
			ProviderID string `json:"providerID"`
		}
		if json.Unmarshal([]byte(raw), &m) == nil {
			id := m.ID
			if id == "" {
				id = m.ModelID
			}
			if m.ProviderID != "" && id != "" {
				return m.ProviderID + "/" + id
			}
			if id != "" {
				return id
			}
			return m.ProviderID
		}
	}
	return raw
}

func msToTime(ms int64) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}
