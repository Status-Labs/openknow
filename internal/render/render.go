// Package render turns a trace into a self-contained HTML page. The same
// renderer drives the CLI dry-run preview and the server's trace page.
//
// All trace content is untrusted model/tool output. Markdown is rendered with
// raw HTML disabled and then sanitized; everything else goes through
// html/template escaping.
package render

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	chromahtml "github.com/alecthomas/chroma/v2/formatters/html"
	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	highlighting "github.com/yuin/goldmark-highlighting/v2"
	"github.com/yuin/goldmark/extension"

	"github.com/Status-Labs/openknow/internal/api"
	"github.com/Status-Labs/openknow/internal/redact"
	"github.com/Status-Labs/openknow/internal/trace"
)

//go:embed page.html.tmpl
var pageTmpl string

//go:embed style.css
var styleCSS string

//go:embed app.js
var appJS string

// Page is everything the trace page needs.
type Page struct {
	Trace    *trace.Trace
	Findings []redact.Finding
	// Preview marks a local dry-run page: nothing has been uploaded.
	Preview bool
	// Nonce is the CSP nonce for inline style and script (server only).
	Nonce string
	// Now is used for relative times; zero means time.Now().
	Now time.Time
	// Viewer is the signed-in reader (server only); CSRF protects sign-out.
	Viewer string
	CSRF   string
	// Team adds the link to the team dashboard (server only).
	Team bool
	// Revisions lists every revision, newest first, for the picker (server
	// only). The shown revision is Trace.Rev.
	Revisions []Revision
	// Access is who can read the trace (server only).
	Access *Access
}

// Access is who can read a trace. Readers and Invites are filled in only for the
// owner, who also gets the controls to change them.
type Access struct {
	Owner   bool
	Team    bool
	Readers []string
	Invites []api.Invite // can't read it yet
}

// Revision is one entry of the revision picker.
type Revision struct {
	Rev      int
	Messages int
	At       time.Time
}

// LatestRev returns the newest revision number, or the trace's own.
func (p Page) LatestRev() int {
	if len(p.Revisions) > 0 {
		return p.Revisions[0].Rev
	}
	return p.Trace.Rev
}

var (
	md = goldmark.New(
		goldmark.WithExtensions(
			extension.GFM,
			highlighting.NewHighlighting(
				highlighting.WithStyle("github"),
				highlighting.WithFormatOptions(chromahtml.WithClasses(true)),
			),
		),
		// Raw HTML stays disabled (goldmark's default): it renders as a comment.
	)

	policy = func() *bluemonday.Policy {
		p := bluemonday.UGCPolicy()
		p.AllowAttrs("class").Matching(regexp.MustCompile(`^[a-zA-Z0-9 _-]+$`)).OnElements("span", "code", "pre", "div")
		p.RequireNoFollowOnLinks(true)
		p.AddTargetBlankToFullyQualifiedLinks(true)
		return p
	}()

	markerRe = regexp.MustCompile(`\[REDACTED:([a-z0-9_-]+)\]`)

	tmpl = template.Must(template.New("page").Funcs(template.FuncMap{
		"markdown":    markdown,
		"plain":       plain,
		"toolArg":     toolArg,
		"toolMeta":    toolMeta,
		"toolCommand": toolCommand,
		"toolInput":   toolInput,
		"toolMix":     toolMix,
		"lines":       lineCount,
		"isLong":      isLong,
		"base":        baseName,
		"iso":         func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"date":        func(t time.Time) string { return t.UTC().Format("Jan 2, 2006 · 15:04 UTC") },
		"add":         func(a, b int) int { return a + b },
		"ago":         ago,
		"noteType":    func(k string) string { return trace.NoteTypes[k] },
		"agentName": func(a string) string {
			if n := trace.Agents[a]; n != "" {
				return n
			}
			return a
		},
		"plural":      plural,
		"css":         BaseCSS,
		"serverCSS":   ServerCSS,
		"themeJS":     ThemeJS,
		"themePicker": ThemePicker,
		"js":          func() template.JS { return template.JS(appJS) },
	}).Parse(pageTmpl))
)

// Write renders the page to w.
func Write(w io.Writer, p Page) error {
	if p.Now.IsZero() {
		p.Now = time.Now()
	}
	return tmpl.Execute(w, p)
}

// HTML renders the page to a byte slice.
func HTML(p Page) ([]byte, error) {
	var b bytes.Buffer
	if err := Write(&b, p); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// chips replaces redaction markers in already-escaped HTML with styled chips.
func chips(escaped string) string {
	escaped = trace.StandInRe.ReplaceAllStringFunc(escaped, func(s string) string {
		return `<span class="redacted" title="Replaced before sharing. The same number is the same one throughout.">` +
			template.HTMLEscapeString(redact.StandInLabel(s)) + `</span>`
	})
	return markerRe.ReplaceAllStringFunc(escaped, func(s string) string {
		label := redact.Label(markerRe.FindStringSubmatch(s)[1])
		return `<span class="redacted" title="Removed before sharing">redacted · ` +
			template.HTMLEscapeString(label) + `</span>`
	})
}

func markdown(s string) template.HTML {
	var b bytes.Buffer
	if err := md.Convert([]byte(s), &b); err != nil {
		return plain(s)
	}
	return template.HTML(chips(policy.Sanitize(b.String())))
}

// plain escapes s for use inside <pre> and turns markers into chips.
func plain(s string) template.HTML {
	return template.HTML(chips(template.HTMLEscapeString(s)))
}

var argKeys = []string{"command", "filePath", "file_path", "path", "pattern", "url", "query", "description", "name"}

// toolArg is the short argument shown in a collapsed tool row.
func toolArg(t trace.Tool) string {
	switch in := t.Input.(type) {
	case map[string]any:
		for _, k := range argKeys {
			if s, ok := in[k].(string); ok && strings.TrimSpace(s) != "" {
				return oneLine(s)
			}
		}
	case string:
		return oneLine(in)
	}
	return ""
}

func oneLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i] + " …"
	}
	const max = 120
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "…"
	}
	return s
}

// toolMix summarizes a run of tool calls, e.g. "47 shell · 15 write · 3 more".
func toolMix(tools []trace.Tool) string {
	counts := map[string]int{}
	var order []string
	errs := 0
	for _, t := range tools {
		if counts[t.Name] == 0 {
			order = append(order, t.Name)
		}
		counts[t.Name]++
		if t.Error {
			errs++
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return counts[order[i]] > counts[order[j]] })
	var parts []string
	for i, name := range order {
		if i == 4 {
			parts = append(parts, fmt.Sprintf("%d more", len(order)-4))
			break
		}
		parts = append(parts, fmt.Sprintf("%d %s", counts[name], name))
	}
	if errs > 0 {
		parts = append(parts, plural(errs, "error"))
	}
	return strings.Join(parts, " · ")
}

// toolMeta is the right-hand summary of a tool row, e.g. "12 lines".
func toolMeta(t trace.Tool) string {
	if t.Error {
		return "error"
	}
	n := lineCount(t.Output)
	if n == 0 {
		return "no output"
	}
	return plural(n, "line")
}

// toolCommand returns the shell command if the tool input has one.
func toolCommand(t trace.Tool) string {
	if in, ok := t.Input.(map[string]any); ok {
		if s, ok := in["command"].(string); ok {
			return s
		}
	}
	return ""
}

// toolInput is the input as pretty JSON, without a command shown separately.
func toolInput(t trace.Tool) string {
	v := t.Input
	if in, ok := v.(map[string]any); ok {
		if _, has := in["command"].(string); has {
			rest := make(map[string]any, len(in))
			for k, val := range in {
				if k != "command" {
					rest[k] = val
				}
			}
			if len(rest) == 0 {
				return ""
			}
			v = rest
		}
	}
	if v == nil {
		return ""
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Sprint(v)
	}
	return strings.TrimSpace(b.String())
}

func lineCount(s string) int {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return 0
	}
	return strings.Count(s, "\n") + 1
}

func isLong(s string) bool { return len(s) > 2400 || lineCount(s) > 28 }

func baseName(p string) string {
	if p == "" {
		return ""
	}
	return path.Base(p)
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// ago formats t relative to now, e.g. "5m ago".
func ago(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	case d < 30*24*time.Hour:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
	return t.UTC().Format("Jan 2, 2006")
}
