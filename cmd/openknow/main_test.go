package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Status-Labs/openknow/internal/api"
)

// home points every lookup at an empty home folder with two Claude Code sessions.
func home(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, ".config"))
	for _, v := range append([]string{"XDG_DATA_HOME", "OPENCODE_DB", "CLAUDE_CONFIG_DIR", "OPENKNOW_TOKEN", "OPENKNOW_SERVER"}, chatVars...) {
		t.Setenv(v, "")
	}
	project := filepath.Join(dir, ".claude", "projects", "p")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"aaaa-1", "aaaa-2"} {
		line := `{"type":"user","uuid":"u","cwd":"/x","timestamp":"2026-12-01T10:00:00Z","message":{"content":"hello from ` + id + `"}}` + "\n"
		if err := os.WriteFile(filepath.Join(project, id+".jsonl"), []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestShareUsesTheCurrentChat(t *testing.T) {
	dir := home(t)
	preview := func() (string, error) {
		var out bytes.Buffer
		err := run([]string{"share", "--dry-run", "--no-open", "--out", filepath.Join(dir, "preview")}, &out, &out)
		return out.String(), err
	}
	if _, err := preview(); err == nil || !strings.Contains(err.Error(), "no sessions in") {
		t.Errorf("outside a chat, in a directory without sessions: %v", err)
	}
	t.Setenv("CLAUDE_CODE_SESSION_ID", "aaaa-1")
	if out, err := preview(); err != nil || !strings.Contains(out, "hello from aaaa-1") {
		t.Errorf("in a chat: %v\n%s", err, out)
	}
	t.Setenv("CLAUDE_CODE_SESSION_ID", "gone")
	if _, err := preview(); err == nil || !strings.Contains(err.Error(), "can't find the chat") {
		t.Errorf("an unknown chat must not share another session: %v", err)
	}
}

func TestSkillInstall(t *testing.T) {
	dir := home(t)
	install := func() error { return run([]string{"skill", "install"}, &bytes.Buffer{}, &bytes.Buffer{}) }
	path := filepath.Join(dir, ".claude", "skills", "openknow", "SKILL.md")
	for range 2 { // installing again updates it
		if err := install(); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(data, []byte("---\nname: openknow\n")) || !bytes.Contains(data, skillMark) {
		t.Fatalf("%v\n%s", err, data)
	}
	if err := os.WriteFile(path, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := install(); err == nil {
		t.Error("someone else's skill was replaced")
	}
}

func TestMatchTrace(t *testing.T) {
	list := []api.TraceInfo{{ID: "trace_one", SessionID: "ses_abc1"}, {ID: "trace_two", SessionID: "ses_abc2"}}
	for ref, want := range map[string]string{"trace_two": "trace_two", "ses_abc1": "trace_one", "ses_abc": "", "ses_x": ""} {
		got, err := matchTrace(list, ref)
		if (err != nil) != (want == "") || (err == nil && got.ID != want) {
			t.Errorf("%s: %v %v", ref, got, err)
		}
	}
}

func TestUndoText(t *testing.T) {
	got := undoText("https://ok.test/t/abc", true, []string{"old@x.com"}, []string{"old@x.com", "typo@x.com"})
	if want := "Shared by mistake? Undo: openknow grant https://ok.test/t/abc --team typo@x.com --revoke"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := undoText("u", false, []string{"old@x.com"}, []string{"old@x.com"}); got != "" {
		t.Errorf("nothing was added, got %q", got)
	}
}

func TestLessonsOnOff(t *testing.T) {
	dir := home(t)
	file := filepath.Join(dir, ".claude", "skills", "openknow-lessons", "SKILL.md")
	do := func(args ...string) error { return run(args, &bytes.Buffer{}, &bytes.Buffer{}) }
	exists := func() bool { _, err := os.Stat(file); return err == nil }

	if err := do("skill", "install"); err != nil || exists() {
		t.Fatalf("installing the sharing skill turned lessons on: %v", err)
	}
	if err := do("lessons", "on"); err != nil || !exists() {
		t.Fatalf("on: %v", err)
	}
	// A newer version updates it with the main skill.
	if err := os.WriteFile(file, append([]byte("old "), lessonsMark...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := do("skill", "install"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(file); !bytes.Equal(got, lessonsMD) {
		t.Error("skill install didn't update it")
	}
	if err := do("lessons", "off"); err != nil || exists() {
		t.Fatalf("off: %v", err)
	}
	// Someone else's skill is left alone.
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if do("lessons", "off") == nil || do("lessons", "on") == nil || !exists() {
		t.Error("touched a skill it didn't write")
	}
}

func TestNoteDryRun(t *testing.T) {
	dir := home(t)
	repo := filepath.Join(dir, "work", "shop")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "n.md")
	if err := os.WriteFile(file, []byte("Fixed it with ghp_"+strings.Repeat("a1B2", 9)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repo)
	var out bytes.Buffer
	if err := run([]string{"note", file, "--type", "bug", "--title", "Checkout", "--dry-run"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Bug solved · shop", "only you", "[REDACTED:github_token]", "Nothing was uploaded"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("preview lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), dir) || strings.Contains(out.String(), "a1B2a1B2") {
		t.Errorf("preview leaks:\n%s", out.String())
	}
	if err := run([]string{"note", file, "--type", "rant", "--title", "x", "--dry-run"}, &out, &out); err == nil {
		t.Error("accepted an unknown type")
	}
}
