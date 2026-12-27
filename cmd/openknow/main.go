// Command openknow shares redacted coding-agent sessions privately.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Status-Labs/openknow/internal/redact"
	"github.com/Status-Labs/openknow/internal/render"
	"github.com/Status-Labs/openknow/internal/trace"
)

var version = "dev"

const usage = `openknow: share coding-agent sessions privately

Usage:
  openknow login [SERVER]               sign the CLI in with an API token (default http://localhost:8484)
  openknow list                         recent sessions (• = current directory)
  openknow share [session] --dry-run    redact and preview locally; nothing is uploaded
  openknow share [session]              redact, confirm and upload; only you can read it
  openknow share [session] --to EMAIL   ... and invite this person to read it (repeat --to for more)
  openknow share [session] --team       ... every member of the server
  openknow grant [trace] EMAIL...       invite more people to read a shared trace (--revoke to remove)
  openknow grant [trace] EMAIL --approve   let someone who accepted your invitation read it
  openknow grant [trace] --team         let every member read it (--team --revoke to stop)
  openknow unshare [trace]              permanently unshare a trace
  openknow hide NAME...                 always replace these names, such as customers (--remove to stop)
  openknow skill install                share from inside a Claude Code or OpenCode chat
  openknow note FILE.md --type TYPE --title TITLE   save a short write-up (bug, breakthrough or lesson)
  openknow lessons on|off               have your agent offer to save write-ups; it asks every time
  openknow search "WORDS"               find notes and sessions you can read (--notes or --sessions for one kind)
  openknow read LINK                    print one as text (--find "WORDS" for the parts of a session that match)
  openknow recall on|off                have your agent search them when it's stuck
  openknow version

[session] is a session id or unique prefix. [trace] is a trace link, trace id or session id.
Both default to the chat the command runs in, or else the newest session in this directory.
Reads Claude Code and OpenCode sessions. Set CLAUDE_CONFIG_DIR or OPENCODE_DB if yours are elsewhere.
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
	case "note":
		return cmdNote(args[1:], stdout)
	case "hide":
		return cmdHide(args[1:], stdout)
	case "skill":
		return cmdSkill(args[1:], stdout)
	case "lessons":
		return cmdLessons(args[1:], stdout)
	case "recall":
		return cmdRecall(args[1:], stdout)
	case "search":
		return cmdSearch(args[1:], stdout)
	case "read":
		return cmdRead(args[1:], stdout)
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

func cmdList(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	limit := fs.Int("n", 20, "number of sessions to show")
	all := fs.Bool("all", false, "show every session")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	src, err := openSources()
	if err != nil {
		return err
	}
	defer src.close()
	if *all {
		*limit = 0
	}
	shown, total, err := src.list(*limit)
	if err != nil {
		return err
	}
	if len(shown) == 0 {
		fmt.Fprintln(out, "No sessions found")
		return nil
	}
	st := newStyle(os.Stdout)
	cwd, _ := os.Getwd()
	here, _ := filepath.EvalSymlinks(cwd)
	now := time.Now()
	shared := sharedSessions()
	for _, s := range shown {
		mark := " "
		if dir, err := filepath.EvalSymlinks(s.Cwd); err == nil && dir == here {
			mark = st.accent("•")
		}
		share := padRunes("", 10)
		if t, ok := shared[s.Agent+"/"+s.ID]; ok {
			switch {
			case t.Unshared:
				share = st.dim(padRunes("unshared", 10))
			case s.UpdatedAt.After(t.UpdatedAt):
				share = st.yellow(padRunes(fmt.Sprintf("rev %d *", t.Rev), 10))
			default:
				share = st.green(padRunes(fmt.Sprintf("rev %d", t.Rev), 10))
			}
		}
		fmt.Fprintf(out, "%s %s  %s  %s  %s  %s  %s %s\n",
			mark,
			st.dim(fmt.Sprintf("%-16.16s", s.ID)), // enough to pass back as a prefix,
			padRunes(trace.Agents[s.Agent], 11),
			fmt.Sprintf("%-9s", ago(s.UpdatedAt, now)),
			fmt.Sprintf("%4d msgs", s.MessageCount),
			share,
			st.bold(padRunes(truncRunes(s.Title, 44), 44)),
			st.dim(filepath.Base(s.Cwd)))
	}
	if shared != nil {
		fmt.Fprintln(out, st.dim("rev N = shared · * = changed since the last share (run `openknow share` to update)"))
	}
	if hidden := total - len(shown); hidden > 0 {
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
	team := fs.Bool("team", false, "let every member of the server read it")
	fs.Var(&to, "to", "email to share with (repeatable or comma-separated)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return fmt.Errorf("share takes at most one session, got %d", len(pos))
	}
	src, err := openSources()
	if err != nil {
		return err
	}
	defer src.close()
	raw, err := src.load(strings.Join(pos, ""))
	if err != nil {
		return err
	}
	known, err := privateNames()
	if err != nil {
		return err
	}
	red, findings := redact.Trace(raw, known...)

	st := newStyle(os.Stdout)
	st.label(out, "Session", fmt.Sprintf("%s  %s", st.bold(red.Title),
		st.dim(fmt.Sprintf("(%s · %s · %s · %s)", trace.Agents[red.Agent], red.SessionID, plural(len(red.Messages), "message"), plural(red.ToolCount(), "tool call")))))
	if !*dryRun {
		return upload(red, findings, to, *team, *yes, os.Stdin, out)
	}
	printFindings(out, st, findings)
	st.label(out, "Readers", previewReaders(red, to, *team))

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

// previewReaders says who could read t once it's uploaded, counting anyone it's
// already shared with.
func previewReaders(t *trace.Trace, to []string, team bool) string {
	_, client, err := signedIn()
	if err != nil {
		return readersText(team, mergeEmails(nil, to), nil)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	plan, err := planShare(ctx, client, t.Agent, t.SessionID, to, team)
	if err != nil {
		return readersText(team, mergeEmails(nil, to), nil) + ", plus anyone it's already shared with (couldn't reach the server to check)"
	}
	return readersText(plan.team, plan.grants, plan.invites)
}

func printFindings(out io.Writer, st style, all []redact.Finding) {
	findings := redact.Secrets(all)
	defer printDetails(out, st, all)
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

// printDetails counts the private details that were removed, such as IP addresses.
// There can be hundreds, so it doesn't list them.
func printDetails(out io.Writer, st style, findings []redact.Finding) {
	counts := map[string]int{}
	var order []string
	for _, f := range findings {
		if !f.Detail || f.StandIn != "" {
			continue
		}
		if counts[f.Label] == 0 {
			order = append(order, f.Label)
		}
		counts[f.Label]++
	}
	for i, l := range order {
		order[i] = fmt.Sprintf("%s ×%d", l, counts[l])
	}
	if len(order) > 0 {
		st.label(out, "Private", st.yellow(strings.Join(order, ", ")+" redacted"))
	}
	printPersonal(out, st, findings)
}

// printPersonal lists what personal details were replaced with, most frequent first.
func printPersonal(out io.Writer, st style, findings []redact.Finding) {
	var all []redact.Finding
	for _, f := range findings {
		if f.StandIn != "" {
			all = append(all, f)
		}
	}
	if len(all) == 0 {
		return
	}
	slices.SortStableFunc(all, func(a, b redact.Finding) int { return b.Count - a.Count })
	st.label(out, "Personal", st.yellow(plural(len(all), "personal detail")+" replaced"))
	const max = 12
	for i, f := range all {
		if i == max {
			fmt.Fprintln(out, st.dim(fmt.Sprintf("         … and %d more (listed in the preview)", len(all)-max)))
			break
		}
		fmt.Fprintf(out, "         %-20s %s %s\n", f.Label, f.Snippet, st.dim(fmt.Sprintf("×%d", f.Count)))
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
