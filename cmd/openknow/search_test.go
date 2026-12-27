package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Status-Labs/openknow/internal/api"
)

// fakeServer answers the CLI and records what it was asked.
func fakeServer(t *testing.T, reply any) (path *string, body *map[string]any) {
	t.Helper()
	path, body = new(string), &map[string]any{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*path, *body = r.URL.String(), map[string]any{}
		if err := gunzipJSON(r, body); err != nil {
			t.Error(err)
		}
		json.NewEncoder(w).Encode(reply) //nolint:errcheck
	}))
	t.Cleanup(ts.Close)
	t.Setenv("OPENKNOW_SERVER", ts.URL)
	t.Setenv("OPENKNOW_TOKEN", "okt_test")
	return path, body
}

func gunzipJSON(r *http.Request, v any) error {
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		return err
	}
	return json.NewDecoder(zr).Decode(v)
}

func TestSearch(t *testing.T) {
	home(t)
	path, body := fakeServer(t, api.SearchResponse{Words: 3, Results: []api.SearchResult{
		{TraceMeta: api.TraceMeta{URL: "https://ok.test/t/note1", Type: "bug", Title: "DNS\x1b[2J fix", Owner: "bob@example.com"}, Matched: 3, Excerpt: "it was dns"},
		{TraceMeta: api.TraceMeta{URL: "https://ok.test/t/ses1", Type: "session", Agent: "claude-code", Title: "Debugging", Messages: 9, Mine: true}, Matched: 2},
	}})
	do := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(args, &out, &out)
		return out.String(), err
	}
	out, err := do("search", "dns", "timeout", "-n", "3", "--notes", "-windows")
	if err != nil {
		t.Fatal(err)
	}
	if *path != "/api/search" || (*body)["query"] != "dns timeout -windows" || (*body)["kind"] != "notes" || (*body)["limit"] != 3.0 {
		t.Errorf("sent %s %v", *path, *body)
	}
	for _, want := range []string{"reference only", "Bug solved · by bob@example.com", "> it was dns", "openknow read https://ok.test/t/note1\n",
		"has 2 of 3 words", `openknow read https://ok.test/t/ses1 --find "dns timeout -windows"`} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("printed a terminal control sequence")
	}
	if out, err := do("search", "dns", "--json"); err != nil || !json.Valid([]byte(out)) {
		t.Errorf("json: %v\n%s", err, out)
	}

	// Private details never leave.
	secret := "ghp_" + strings.Repeat("a1B2", 9)
	if err := run([]string{"hide", "Acme"}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if _, err := do("search", "login fails for ada@acme-robotics.com at Acme with "+secret); err != nil {
		t.Fatal(err)
	}
	if q := (*body)["query"].(string); strings.ContainsAny(q, "@[") || strings.Contains(q, "Acme") || strings.Contains(q, "a1B2") || !strings.Contains(q, "login fails") {
		t.Errorf("sent %q", q)
	}
	*path = ""
	if _, err := do("search", secret); err == nil || *path != "" {
		t.Errorf("searched for a secret: %v", err)
	}
	for _, bad := range [][]string{{"search"}, {"search", "x", "--notes", "--sessions"}, {"search", "x", "--nope"},
		{"read"}, {"read", "https://ok.test/t/abcdefgh1", "--from", "2", "--message", "3"}, {"read", "a b"}} {
		if _, err := do(bad...); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestRead(t *testing.T) {
	home(t)
	path, body := fakeServer(t, api.ReadResponse{TraceMeta: api.TraceMeta{URL: "https://ok.test/t/abcdefgh1", Type: "session", Title: "Debugging", Messages: 9},
		Parts: []api.Part{{Message: 4, Role: "user", Text: "why\x1b]0;x\x07?", Cut: true}}, Next: 5, Found: 2})
	var out bytes.Buffer
	if err := run([]string{"read", "https://ok.test/t/abcdefgh1", "--find", "dns"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if *path != "/api/traces/abcdefgh1/read" || (*body)["find"] != "dns" {
		t.Errorf("sent %s %v", *path, *body)
	}
	for _, want := range []string{"reference only", "Showing 1 of 2 messages that match", "message 4 of 9, user, shortened", "--message N", "--from 5"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("lacks %q:\n%s", want, out.String())
		}
	}
	if strings.ContainsAny(out.String(), "\x1b\x07") {
		t.Error("printed a terminal control sequence")
	}
}

func TestRecallOnOff(t *testing.T) {
	dir := home(t)
	file := filepath.Join(dir, ".claude", "skills", "openknow-recall", "SKILL.md")
	do := func(args ...string) error { return run(args, &bytes.Buffer{}, &bytes.Buffer{}) }
	if err := do("skill", "install"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("installing the sharing skill turned recall on")
	}
	if err := do("recall", "on"); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, recallMD) || !bytes.Contains(got, recallMark) {
		t.Fatalf("on: %v", err)
	}
	if err := do("recall", "off"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("off left it there")
	}
}
