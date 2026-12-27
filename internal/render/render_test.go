package render

import (
	"strings"
	"testing"
	"time"

	"github.com/Status-Labs/openknow/internal/redact"
	"github.com/Status-Labs/openknow/internal/trace"
)

func page(t *testing.T, p Page) string {
	t.Helper()
	b, err := HTML(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sample() *trace.Trace {
	at := time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)
	return &trace.Trace{
		SchemaVersion: 1, Agent: "opencode", SessionID: "ses_1",
		Title: `Fix <script>alert("t")</script> bug`, Cwd: "/home/me/repos/demo", Model: "prov/model",
		CreatedAt: at,
		Messages: []trace.Message{
			{Role: "user", CreatedAt: at, Text: "Hi <img src=x onerror=alert(1)> and [click](javascript:alert(2))\n\n<script>alert(3)</script>"},
			{Role: "assistant", CreatedAt: at, Text: "Here:\n\n```go\nfunc main() {}\n```\n\nKey was " + redact.Marker("openai_key") + " from [EMAIL_1]",
				Tools: []trace.Tool{
					{Name: "shell", Input: map[string]any{"command": "echo </pre><script>alert(4)</script>", "workdir": "/tmp"}, Output: "line1\nline2\n" + redact.Marker("github_token")},
					{Name: "read", Input: map[string]any{"filePath": "/etc/hosts"}, Output: "nope", Error: true},
				}},
		},
	}
}

func TestNoScriptInjection(t *testing.T) {
	html := page(t, Page{Trace: sample()})
	// Our theme script runs in <head>, before any trace content but the title.
	// Take out exactly that one, so every other <script> still counts.
	theme := "<script>" + themeJS + "</script>"
	if n := strings.Count(html, theme); n != 1 {
		t.Fatalf("want exactly 1 theme script, got %d", n)
	}
	html = strings.Replace(html, theme, "", 1)
	// Everything before our own trailing <script> comes from the template and
	// (escaped or sanitized) trace content.
	body := html[:strings.LastIndex(html, "<script")]
	for _, bad := range []string{"<script", "<img", "onerror=", `href="javascript`} {
		if strings.Contains(body, bad) {
			t.Errorf("unsafe %q rendered", bad)
		}
	}
	if !strings.Contains(body, "Fix &lt;script&gt;") {
		t.Error("title should be escaped, not dropped")
	}
	if n := strings.Count(html, "<script"); n != 1 {
		t.Errorf("want exactly 1 <script> (ours), got %d", n)
	}
}

func TestContent(t *testing.T) {
	html := page(t, Page{Trace: sample(), Preview: true, Findings: []redact.Finding{
		{Message: 2, Field: "text", Type: "openai_key", Label: "OpenAI key", Snippet: "sk-proj-…[REDACTED]"},
	}})
	for _, want := range []string{
		`class="chroma"`,                      // highlighted code block
		`redacted · OpenAI key`,               // chip in prose
		`>Email address 1<`,                   // a stand-in
		`redacted · GitHub token`,             // chip in tool output
		`<span class="t-name">shell</span>`,   // tool row
		`echo &lt;/pre&gt;&lt;script&gt;`,     // escaped command
		`<span class="t-meta">error</span>`,   // error tool
		`<span class="t-meta">3 lines</span>`, // line count
		`href="#m2"`,                          // finding links to message
		`Preview</span>`,                      // preview pill
		`Content-Security-Policy`,             // preview CSP meta
		`<dd title="/home/me/repos/demo">demo</dd>`,
		`2 messages · 2 tool calls`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(html, "[REDACTED:") {
		t.Error("raw marker left in page")
	}
}

func TestServerModeUsesNonce(t *testing.T) {
	tr := sample()
	tr.Rev = 3
	html := page(t, Page{Trace: tr, Nonce: "abc123"})
	if !strings.Contains(html, `<script nonce="abc123">`) || !strings.Contains(html, `<style nonce="abc123">`) {
		t.Error("nonce missing")
	}
	if strings.Contains(html, "Content-Security-Policy") {
		t.Error("server pages set CSP as a header, not a meta tag")
	}
	if !strings.Contains(html, "rev 3") || !strings.Contains(html, "data-copy-link") {
		t.Error("server header missing rev / copy link")
	}
}

func TestFontsOnlyFromServer(t *testing.T) {
	if html := page(t, Page{Trace: sample(), Preview: true}); strings.Contains(html, "url(") || strings.Contains(html, "@font-face") {
		t.Error("a local preview must not request anything")
	}
	html := page(t, Page{Trace: sample(), Nonce: "abc123"})
	files, _ := Fonts.ReadDir("fonts")
	if len(files) != 2 || strings.Count(html, "url(") != 2 {
		t.Fatalf("want 2 fonts, got %d embedded and %d linked", len(files), strings.Count(html, "url("))
	}
	for _, f := range files {
		if !strings.Contains(html, `url("/assets/fonts/`+f.Name()+`")`) {
			t.Errorf("%s isn't linked", f.Name())
		}
	}
}

func TestToolArg(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{map[string]any{"command": "ls -la\nwc -l"}, "ls -la …"},
		{map[string]any{"filePath": "/a/b.go"}, "/a/b.go"},
		{map[string]any{"pattern": "TODO", "path": "src"}, "src"},
		{"raw string", "raw string"},
		{nil, ""},
	}
	for _, c := range cases {
		if got := toolArg(trace.Tool{Input: c.in}); got != c.want {
			t.Errorf("toolArg(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestLongToolRunsAreGrouped(t *testing.T) {
	tr := sample()
	var tools []trace.Tool
	for i := 0; i < 8; i++ {
		tools = append(tools, trace.Tool{Name: "shell", Output: "ok"})
	}
	tools = append(tools, trace.Tool{Name: "write", Output: "ok", Error: true})
	tr.Messages[1].Tools = tools
	html := page(t, Page{Trace: tr})
	if !strings.Contains(html, `<details class="tool-group">`) {
		t.Fatal("expected a collapsed tool group")
	}
	if !strings.Contains(html, "9 tool calls") || !strings.Contains(html, "8 shell · 1 write · 1 error") {
		t.Errorf("group summary wrong")
	}
	if strings.Contains(page(t, Page{Trace: sample()}), `<details class="tool-group">`) {
		t.Error("short runs should not be grouped")
	}
}
