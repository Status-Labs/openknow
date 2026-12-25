package opencode

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Status-Labs/openknow/internal/trace"
)

// fixture builds a minimal OpenCode database with the columns the adapter reads.
func fixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "opencode.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stmts := []string{
		`CREATE TABLE session_v2 (id text PRIMARY KEY, parent_id text, directory text NOT NULL,
			title text, model text, time_created integer NOT NULL, time_updated integer NOT NULL)`,
		`CREATE TABLE session_message (id text PRIMARY KEY, session_id text NOT NULL, type text NOT NULL,
			seq integer NOT NULL, time_created integer NOT NULL, data text NOT NULL)`,
		`CREATE TABLE session_part (message_id text NOT NULL, session_id text NOT NULL, ordinal integer NOT NULL,
			type text NOT NULL, time_created integer NOT NULL, data text NOT NULL)`,

		`INSERT INTO session_v2 VALUES
			('ses_aaa1', NULL, '/work/demo', 'Demo session', '{"id":"m1","providerID":"prov"}', 1000, 5000),
			('ses_aaa2', NULL, '/work/other', '', NULL, 1000, 3000),
			('ses_child', 'ses_aaa1', '/work/demo', 'subagent', NULL, 1000, 9000)`,

		`INSERT INTO session_message VALUES
			('m1', 'ses_aaa1', 'user', 1, 1100, '{"text":"list the files"}'),
			('m2', 'ses_aaa1', 'assistant', 2, 1200, '{}'),
			('m3', 'ses_aaa1', 'system', 3, 1300, '{"text":"internal instructions"}'),
			('m4', 'ses_aaa1', 'user', 4, 1400, '{}'),
			('m5', 'ses_aaa1', 'compaction', 5, 1500, '{"summary":"x"}')`,

		`INSERT INTO session_part VALUES
			('m2', 'ses_aaa1', 0, 'reasoning', 1200, '{"type":"reasoning","text":"thinking..."}'),
			('m2', 'ses_aaa1', 1, 'text', 1200, '{"type":"text","text":"Let me look."}'),
			('m2', 'ses_aaa1', 2, 'tool', 1210, '{"type":"tool","name":"shell","state":{"status":"completed","input":{"command":"ls -la\nwc -l"},"content":[{"type":"text","text":"a.go\nb.go"}]}}'),
			('m2', 'ses_aaa1', 3, 'tool', 1220, '{"type":"tool","name":"read","state":{"status":"error","input":{"path":"/nope"},"error":"file not found"}}'),
			('m2', 'ses_aaa1', 4, 'text', 1230, '{"type":"text","text":"Two Go files."}'),
			('m4', 'ses_aaa1', 0, 'text', 1400, '{"type":"text","text":"thanks\u0000!"}')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%v\n%s", err, s)
		}
	}
	return path
}

func open(t *testing.T) *DB {
	t.Helper()
	db, err := Open(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestListSessions(t *testing.T) {
	sessions, err := open(t).ListSessions()
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 {
		t.Fatalf("want 2 top-level sessions, got %+v", sessions)
	}
	s := sessions[0]
	if s.ID != "ses_aaa1" || s.Title != "Demo session" || s.Model != "prov/m1" || s.MessageCount != 3 {
		t.Errorf("unexpected first session: %+v", s)
	}
	if sessions[1].Title != "Untitled session" {
		t.Errorf("empty title should default, got %q", sessions[1].Title)
	}
}

func TestMatch(t *testing.T) {
	db := open(t)
	for ref, want := range map[string]string{
		"ses_aaa2":  "ses_aaa2",
		"ses_aaa":   "ses_aaa1,ses_aaa2",
		"ses_child": "ses_aaa1", // a sub-agent's session stands for its parent
		"nope":      "",
	} {
		if got, err := db.Match(ref); err != nil || strings.Join(got, ",") != want {
			t.Errorf("%s: %v %v, want %s", ref, got, err, want)
		}
	}
}

func TestLoadSession(t *testing.T) {
	tr, err := open(t).LoadSession("ses_aaa1")
	if err != nil {
		t.Fatal(err)
	}
	if tr.Agent != "opencode" || tr.Cwd != "/work/demo" || tr.Model != "prov/m1" {
		t.Errorf("metadata: %+v", tr)
	}
	// user, assistant(text + 2 tools), assistant(text), user
	if len(tr.Messages) != 4 {
		t.Fatalf("want 4 messages, got %d: %+v", len(tr.Messages), tr.Messages)
	}
	m := tr.Messages
	if m[0].Role != "user" || m[0].Text != "list the files" {
		t.Errorf("m0: %+v", m[0])
	}
	if m[1].Role != "assistant" || m[1].Text != "Let me look." || len(m[1].Tools) != 2 {
		t.Fatalf("m1: %+v", m[1])
	}
	shell := m[1].Tools[0]
	if shell.Name != "shell" || shell.Output != "a.go\nb.go" || shell.Error {
		t.Errorf("shell tool: %+v", shell)
	}
	if cmd := shell.Input.(map[string]any)["command"]; cmd != "ls -la\nwc -l" {
		t.Errorf("input should keep real newlines: %q", cmd)
	}
	if read := m[1].Tools[1]; !read.Error || read.Output != "file not found" {
		t.Errorf("error tool: %+v", read)
	}
	if m[2].Text != "Two Go files." || len(m[2].Tools) != 0 {
		t.Errorf("m2: %+v", m[2])
	}
	if m[3].Text != "thanks!" {
		t.Errorf("NUL bytes should be stripped: %q", m[3].Text)
	}
	for _, msg := range m {
		if strings.Contains(msg.Text, "thinking") || strings.Contains(msg.Text, "internal") {
			t.Errorf("reasoning/system content leaked: %q", msg.Text)
		}
	}
}

func TestTruncate(t *testing.T) {
	s := strings.Repeat("é", 10) // 20 bytes
	got := trace.Truncate(s, 5)
	if !strings.HasPrefix(got, "éé\n…[truncated 16 bytes]") {
		t.Errorf("got %q", got)
	}
}
