package claudecode

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const session = `{"type":"mode","mode":"default"}
{"type":"attachment","uuid":"a0","parentUuid":null,"attachment":{"type":"instructions","prompt":"PRIVATE instructions"}}
{"type":"user","uuid":"u0","parentUuid":"a0","cwd":"/work/demo","timestamp":"2026-12-01T10:00:00Z","message":{"role":"user","content":"REWOUND prompt"}}
{"type":"assistant","uuid":"r0","parentUuid":"u0","timestamp":"2026-12-01T10:00:01Z","message":{"id":"m0","model":"claude-opus-5-6","content":[{"type":"text","text":"REWOUND reply"}]}}
{"type":"user","uuid":"u1","parentUuid":"a0","cwd":"/work/demo","timestamp":"2026-12-01T10:01:00Z","origin":{"kind":"human"},"message":{"role":"user","content":"list the files<system-reminder>PRIVATE reminder</system-reminder>"}}
{"type":"assistant","uuid":"r1","parentUuid":"u1","timestamp":"2026-12-01T10:01:01Z","message":{"id":"m1","model":"claude-opus-5-6","content":[{"type":"thinking","thinking":"PRIVATE thought"}]}}
{"type":"assistant","uuid":"r2","parentUuid":"r1","timestamp":"2026-12-01T10:01:02Z","message":{"id":"m1","model":"claude-opus-5-6","content":[{"type":"text","text":"Let me look."}]}}
{"type":"assistant","uuid":"r3","parentUuid":"r2","timestamp":"2026-12-01T10:01:03Z","message":{"id":"m1","model":"claude-opus-5-6","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"ls"}}]}}
{"type":"assistant","uuid":"r4","parentUuid":"r3","timestamp":"2026-12-01T10:01:04Z","message":{"id":"m1","model":"claude-opus-5-6","content":[{"type":"tool_use","id":"t2","name":"Read","input":{"file_path":"/nope"}}]}}
{"type":"user","uuid":"o1","parentUuid":"r3","sourceToolAssistantUUID":"r3","timestamp":"2026-12-01T10:01:05Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"a.go\nb.go\n<system-reminder>PRIVATE</system-reminder>"}]}}
{"type":"user","uuid":"o2","parentUuid":"r4","sourceToolAssistantUUID":"r4","timestamp":"2026-12-01T10:01:06Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t2","is_error":true,"content":[{"type":"text","text":"not found"},{"type":"image"}]}]}}
{"type":"attachment","uuid":"q1","parentUuid":"o2","timestamp":"2026-12-01T10:01:07Z","attachment":{"type":"queued_command","commandMode":"prompt","origin":{"kind":"human"},"prompt":"also count them"}}
{"type":"attachment","uuid":"q2","parentUuid":"q1","timestamp":"2026-12-01T10:01:07Z","attachment":{"type":"queued_command","commandMode":"task-notification","prompt":"PRIVATE task"}}
{"type":"assistant","uuid":"r5","parentUuid":"q2","timestamp":"2026-12-01T10:01:08Z","message":{"id":"m2","model":"claude-opus-5-6","content":[{"type":"text","text":"Two files."}]}}
{"type":"assistant","uuid":"s1","parentUuid":"r5","isSidechain":true,"message":{"id":"m9","content":[{"type":"text","text":"PRIVATE sub-agent"}]}}
{"type":"system","subtype":"compact_boundary","uuid":"c1","parentUuid":null,"logicalParentUuid":"r5"}
{"type":"user","uuid":"c2","parentUuid":"c1","isCompactSummary":true,"timestamp":"2026-12-01T10:02:00Z","message":{"role":"user","content":"PRIVATE summary"}}
{"type":"user","uuid":"c3","parentUuid":"c2","message":{"role":"user","content":"<command-name>/clear</command-name>\n<command-args></command-args>"}}
{"type":"user","uuid":"n1","parentUuid":"c3","origin":{"kind":"task-notification"},"timestamp":"2026-12-01T10:02:01Z","message":{"role":"user","content":"<task-notification>PRIVATE</task-notification>"}}
{"type":"user","uuid":"n2","parentUuid":"n1","isMeta":true,"timestamp":"2026-12-01T10:02:01Z","message":{"role":"user","content":"PRIVATE skill text"}}
{"type":"user","uuid":"u2","parentUuid":"n2","timestamp":"2026-12-01T10:02:02Z","message":{"role":"user","content":[{"type":"text","text":"<command-message>openknow</command-message>\n<command-name>/openknow</command-name>\n<command-args>bob@example.com</command-args>"},{"type":"image"}]}}
{"type":"ai-title","aiTitle":"Count files","sessionId":"x"}
{"type":"assistant","uuid":"r6","par`

func TestParse(t *testing.T) {
	tr, err := parse(strings.NewReader(session), "id1")
	if err != nil {
		t.Fatal(err)
	}
	if tr.Agent != "claude-code" || tr.SessionID != "id1" || tr.Title != "Count files" || tr.Cwd != "/work/demo" || tr.Model != "anthropic/claude-opus-5-6" {
		t.Errorf("metadata: %+v", tr)
	}
	if want := time.Date(2026, 12, 1, 10, 2, 2, 0, time.UTC); !tr.UpdatedAt.Equal(want) {
		t.Errorf("updated %s", tr.UpdatedAt)
	}
	var got []string
	for _, m := range tr.Messages {
		s := m.Role + ": " + m.Text
		for _, tool := range m.Tools {
			s += " [" + tool.Name + " " + tool.Status + " " + tool.Output + "]"
		}
		got = append(got, s)
	}
	want := []string{
		"user: list the files",
		"assistant: Let me look. [Bash completed a.go\nb.go] [Read error not found\n[image]]",
		"user: also count them",
		"assistant: Two files.",
		"user: /openknow bob@example.com\n\n[image]",
	}
	if strings.Join(got, "\n--\n") != strings.Join(want, "\n--\n") {
		t.Errorf("got:\n%s", strings.Join(got, "\n--\n"))
	}
}

func TestStore(t *testing.T) {
	dir, work := t.TempDir(), t.TempDir()
	work, err := filepath.EvalSymlinks(work)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Error("want an error without any sessions")
	}
	project := filepath.Join(dir, "projects", notAlnum.ReplaceAllString(work, "-"))
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	body := strings.ReplaceAll(session, "/work/demo", work)
	for i, id := range []string{"abc-1", "abc-2", "empty"} {
		data := body
		if id == "empty" {
			data = `{"type":"mode"}`
		}
		p := filepath.Join(project, id+".jsonl")
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if list, total, err := s.ListSessions(1); err != nil || len(list) != 1 || list[0].ID != "abc-2" || total != 2 {
		t.Errorf("list: %v %d %v", list, total, err)
	}
	if cur, err := s.CurrentSession(work); err != nil || cur.ID != "abc-2" {
		t.Errorf("current: %v %v", cur, err)
	}
	if _, err := s.CurrentSession(dir); err == nil {
		t.Error("no session was started there")
	}
	if ids, _ := s.Match("abc"); len(ids) != 2 {
		t.Errorf("prefix: %v", ids)
	}
	if ids, _ := s.Match("abc-1"); len(ids) != 1 {
		t.Errorf("exact: %v", ids)
	}
}
