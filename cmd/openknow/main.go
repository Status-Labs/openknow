// Command openknow shares redacted coding-agent sessions privately.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Status-Labs/openknow/internal/opencode"
	"github.com/Status-Labs/openknow/internal/redact"
	"github.com/Status-Labs/openknow/internal/render"
	"github.com/Status-Labs/openknow/internal/trace"
)

var version = "dev"

const usage = `openknow: share coding-agent sessions privately

Usage:
  openknow login [SERVER]               sign the CLI in with an API token (default http://localhost:8484)
  openknow list                         recent OpenCode sessions (• = current directory)
  openknow share [session] --dry-run    redact and preview locally; nothing is uploaded
  openknow share [session] --to EMAIL   redact, confirm and share privately (repeat --to for more)
  openknow grant [trace] EMAIL...       let more people read a shared trace (--revoke to remove)
  openknow unshare [trace]              permanently unshare a trace
  openknow version

[session] is a session id or unique prefix. [trace] is a trace link, trace id or session id.
Both default to the newest session in this directory.
Set OPENCODE_DB to read a different OpenCode database.
`

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		st := newStyle(os.Stderr)
		fmt.Fprintf(os.Stderr, "%s %v\n", st.red("error:"), err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return nil
	}
	switch args[0] {
	case "login":
		return cmdLogin(args[1:], os.Stdin, stdout)
	case "list", "ls":
		return cmdList(args[1:], stdout)
	case "share":
		return cmdShare(args[1:], stdout)
	case "grant":
		return cmdGrant(args[1:], stdout)
	case "unshare":
		return cmdUnshare(args[1:], stdout)
	case "version", "--version":
		fmt.Fprintln(stdout, "openknow", version)
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return nil
	default:
		return fmt.Errorf("unknown command %q (run `openknow help`)", args[0])
	}
}

// parseInterspersed parses flags that may appear before or after positional
// arguments, e.g. `share ses_abc --dry-run`.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

func openDB() (*opencode.DB, error) {
	return opencode.Open(opencode.DBPath())
}

func cmdList(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	limit := fs.Int("n", 20, "number of sessions to show")
	all := fs.Bool("all", false, "show every session")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	sessions, err := db.ListSessions()
	if err != nil {
		return err
	}
	if len(sessions) == 0 {
		fmt.Fprintln(out, "No OpenCode sessions found in", opencode.DBPath())
		return nil
	}
	st := newStyle(os.Stdout)
	cwd, _ := os.Getwd()
	here, _ := filepath.EvalSymlinks(cwd)
	now := time.Now()
	shown := sessions
	if !*all && len(shown) > *limit {
		shown = shown[:*limit]
	}
	shared := sharedSessions()
	for _, s := range shown {
		mark := " "
		if dir, err := filepath.EvalSymlinks(s.Cwd); err == nil && dir == here {
			mark = st.accent("•")
		}
		share := padRunes("", 10)
		if t, ok := shared[s.ID]; ok {
			switch {
			case t.Unshared:
				share = st.dim(padRunes("unshared", 10))
			case s.UpdatedAt.After(t.UpdatedAt):
				share = st.yellow(padRunes(fmt.Sprintf("rev %d *", t.Rev), 10))
			default:
				share = st.green(padRunes(fmt.Sprintf("rev %d", t.Rev), 10))
			}
		}
		fmt.Fprintf(out, "%s %s  %s  %s  %s  %s %s\n",
			mark,
			st.dim(s.ID),
			fmt.Sprintf("%-9s", ago(s.UpdatedAt, now)),
			fmt.Sprintf("%4d msgs", s.MessageCount),
			share,
			st.bold(padRunes(truncRunes(s.Title, 44), 44)),
			st.dim(filepath.Base(s.Cwd)))
	}
	if shared != nil {
		fmt.Fprintln(out, st.dim("rev N = shared · * = changed since the last share (run `openknow share` to update)"))
	}
	if hidden := len(sessions) - len(shown); hidden > 0 {
		fmt.Fprintln(out, st.dim(fmt.Sprintf("… %d more (openknow list --all)", hidden)))
	}
	return nil
}

type emails []string

func (e *emails) String() string { return strings.Join(*e, ",") }
func (e *emails) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		addr, err := mail.ParseAddress(part)
		if err != nil || addr.Name != "" || !strings.Contains(addr.Address, "@") {
			return fmt.Errorf("not an email address: %q", part)
		}
		*e = append(*e, strings.ToLower(addr.Address))
	}
	return nil
}

func cmdShare(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "redact and preview locally; upload nothing")
	yes := fs.Bool("yes", false, "share without asking for confirmation")
	noOpen := fs.Bool("no-open", false, "don't open the preview in a browser")
	outDir := fs.String("out", "", "directory for preview files (default: user cache dir)")
	var to emails
	fs.Var(&to, "to", "email to share with (repeatable or comma-separated)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return fmt.Errorf("share takes at most one session, got %d", len(pos))
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()

	var sess opencode.Session
	if len(pos) == 1 {
		sess, err = db.FindSession(pos[0])
	} else {
		cwd, _ := os.Getwd()
		sess, err = db.CurrentSession(cwd)
	}
	if err != nil {
		return err
	}
	raw, err := db.LoadSession(sess.ID)
	if err != nil {
		return err
	}
	red, findings := redact.Trace(raw)

	st := newStyle(os.Stdout)
	st.label(out, "Session", fmt.Sprintf("%s  %s", st.bold(red.Title),
		st.dim(fmt.Sprintf("(%s · %s · %s)", sess.ID, plural(len(red.Messages), "message"), plural(red.ToolCount(), "tool call")))))
	if !*dryRun {
		return upload(red, findings, to, *yes, os.Stdin, out)
	}
	printFindings(out, st, findings)
	if len(to) > 0 {
		st.label(out, "Readers", "you + "+strings.Join(to, ", "))
	}

	dir := *outDir
	if dir == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return fmt.Errorf("find cache dir (use --out): %w", err)
		}
		dir = filepath.Join(cache, "openknow", "preview")
	}
	htmlPath, jsonPath, err := writePreview(dir, red, findings)
	if err != nil {
		return err
	}
	st.label(out, "Preview", htmlPath)
	st.label(out, "JSON", st.dim(jsonPath))
	fmt.Fprintln(out, st.green("Nothing was uploaded."), st.dim("Check the preview, since redaction can't catch everything."))

	if !*noOpen && newStyle(os.Stdout).on {
		if err := openBrowser(htmlPath); err != nil {
			fmt.Fprintln(out, st.dim("(couldn't open a browser: "+err.Error()+")"))
		}
	}
	return nil
}

func printFindings(out io.Writer, st style, findings []redact.Finding) {
	if len(findings) == 0 {
		st.label(out, "Secrets", st.green("none detected"))
		return
	}
	st.label(out, "Secrets", st.yellow(fmt.Sprintf("%s redacted", plural(len(findings), "secret"))))
	const max = 15
	for i, f := range findings {
		if i == max {
			fmt.Fprintln(out, st.dim(fmt.Sprintf("         … and %d more (listed in the preview)", len(findings)-max)))
			break
		}
		fmt.Fprintf(out, "         %-8s %-22s %s\n", f.Location(), f.Label, st.dim(f.Snippet))
	}
}

// writePreview writes the rendered page and the exact upload JSON. Files are
// private to the user (0600), since they contain session content.
func writePreview(dir string, t *trace.Trace, findings []redact.Finding) (string, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("create preview dir: %w", err)
	}
	page, err := render.HTML(render.Page{Trace: t, Findings: findings, Preview: true})
	if err != nil {
		return "", "", fmt.Errorf("render preview: %w", err)
	}
	var js bytes.Buffer
	enc := json.NewEncoder(&js)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(t); err != nil {
		return "", "", fmt.Errorf("encode trace: %w", err)
	}
	base := filepath.Join(dir, safeName(t.SessionID))
	htmlPath, jsonPath := base+".html", base+".json"
	if err := os.WriteFile(htmlPath, page, 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(jsonPath, js.Bytes(), 0o600); err != nil {
		return "", "", err
	}
	return htmlPath, jsonPath, nil
}

func safeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return '_'
	}, s)
}

func openBrowser(path string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", path)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", path)
	default:
		cmd = exec.Command("xdg-open", path)
	}
	cmd.Stdout, cmd.Stderr = nil, nil
	return cmd.Start()
}
