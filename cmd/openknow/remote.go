package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/Status-Labs/openknow/internal/api"
	"github.com/Status-Labs/openknow/internal/redact"
	"github.com/Status-Labs/openknow/internal/trace"
)

const defaultServer = "http://localhost:8484"

// config is stored at <user config dir>/openknow/config.json with mode 0600.
type config struct {
	Server string `json:"server"`
	Token  string `json:"token"`
	Email  string `json:"email"`
}

func configPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "openknow", "config.json"), nil
}

// loadConfig reads the config; OPENKNOW_SERVER and OPENKNOW_TOKEN override it.
func loadConfig() (*config, error) {
	var c config
	path, err := configPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &c); err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
	}
	if v := os.Getenv("OPENKNOW_SERVER"); v != "" {
		c.Server = v
	}
	if v := os.Getenv("OPENKNOW_TOKEN"); v != "" {
		c.Token = v
	}
	return &c, nil
}

func saveConfig(c *config) (string, error) {
	path, err := configPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	data, _ := json.MarshalIndent(c, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

func normalizeServer(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("not a server URL: %q", raw)
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		return "", fmt.Errorf("refusing plain http for %s; use https", u.Host)
	}
	return u.String(), nil
}

func cmdLogin(args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	server := defaultServer
	if len(pos) > 0 {
		server = pos[0]
	} else if c, err := loadConfig(); err == nil && c.Server != "" {
		server = c.Server
	}
	if server, err = normalizeServer(server); err != nil {
		return err
	}
	st := newStyle(os.Stdout)
	fmt.Fprintf(out, "Create a token at %s, then paste it here.\n", st.accent(server+"/settings/tokens"))
	fmt.Fprint(out, "Token: ")
	token, err := readSecret(in)
	fmt.Fprintln(out)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(token, "okt_") {
		return errors.New("that doesn't look like an OpenKnow token (they start with okt_)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	me, err := api.NewClient(server, token).Me(ctx)
	if err != nil {
		return err
	}
	path, err := saveConfig(&config{Server: server, Token: token, Email: me.Email})
	if err != nil {
		return fmt.Errorf("save config: %w", err)
	}
	fmt.Fprintf(out, "%s Signed in to %s as %s %s\n", st.green("✓"), server, st.bold(me.Email), st.dim("("+me.Role+")"))
	fmt.Fprintln(out, st.dim("Token saved to "+path))
	if me.Role == "guest" {
		fmt.Fprintln(out, st.yellow("Note: guests can't share. Ask an admin to make you a member."))
	} else {
		fmt.Fprintln(out, st.dim("To share from inside Claude Code or OpenCode, run: openknow skill install"))
	}
	return nil
}

func readSecret(in io.Reader) (string, error) {
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		b, err := term.ReadPassword(int(f.Fd()))
		return strings.TrimSpace(string(b)), err
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no token provided")
	}
	return strings.TrimSpace(line), nil
}

func confirm(in io.Reader, out io.Writer, prompt string) bool {
	fmt.Fprintf(out, "%s [y/N] ", prompt)
	line, _ := bufio.NewReader(in).ReadString('\n')
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}

func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// upload confirms and sends the redacted trace. On a re-share it shows what
// changed since the last revision and only the findings in new messages.
func upload(t *trace.Trace, findings []redact.Finding, to []string, team, yes bool, in *os.File, out io.Writer) error {
	cfg, client, err := signedIn()
	if err != nil {
		printFindings(out, newStyle(os.Stdout), findings)
		return err
	}
	st := newStyle(os.Stdout)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	plan, err := planShare(ctx, client, t.Agent, t.SessionID, to, team)
	if err != nil {
		printFindings(out, st, findings)
		if api.IsStatus(err, http.StatusUnauthorized) {
			return fmt.Errorf("%v; run `openknow login`", err)
		}
		return err
	}
	prev := plan.prev
	if prev != nil && prev.Unshared {
		return errors.New("this session was unshared, and unsharing is permanent")
	}

	if !plan.private && !team {
		return fmt.Errorf("%s runs an older version that shows every share to all its members; ask its admin to update it, or pass --team if that's what you want", cfg.Server)
	}

	readers := st.bold(readersText(plan.team, plan.grants, plan.invites))
	var prompt string
	if prev == nil {
		printFindings(out, st, findings)
		if !t.IsNote() {
			fmt.Fprintln(out, st.dim("Shares prompts, replies, tool output, file contents and paths as redacted above."))
		}
		fmt.Fprintln(out, st.dim("The people who run the server can read what's stored on it. Run with --dry-run to preview first."))
		st.label(out, "Readers", readers)
		prompt = fmt.Sprintf("Upload to %s?", cfg.Server)
	} else {
		var fresh []redact.Finding
		for _, f := range findings {
			if f.Message == 0 || f.Message > prev.Messages {
				fresh = append(fresh, f)
			}
		}
		printFindings(out, st, fresh)
		if old := len(findings) - len(fresh); old > 0 {
			fmt.Fprintln(out, st.dim(fmt.Sprintf("         (%s in earlier messages, already redacted when last shared)", plural(old, "more"))))
		}
		change := "no new messages"
		if n := len(t.Messages) - prev.Messages; n > 0 {
			change = "+" + plural(n, "message")
		}
		st.label(out, "Shared", fmt.Sprintf("rev %d, %s %s", prev.Rev, ago(prev.UpdatedAt, time.Now()), st.dim("· "+change)))
		st.label(out, "Readers", readers)
		prompt = "Update the share?"
		if len(t.Messages) > prev.Messages {
			prompt = fmt.Sprintf("Update the share (rev %d → %d)?", prev.Rev, prev.Rev+1)
		}
	}
	if !yes {
		if !isTerminal(in) {
			return errors.New("refusing to share without confirmation; pass --yes in scripts")
		}
		if !confirm(in, out, prompt) {
			fmt.Fprintln(out, "Cancelled. Nothing was uploaded.")
			return nil
		}
	}

	res, err := client.Upload(ctx, &api.UploadRequest{Trace: t, Grants: to, Team: team})
	if err != nil {
		var se *api.StatusError
		if errors.As(err, &se) {
			switch se.Status {
			case http.StatusUnprocessableEntity:
				printFindings(out, st, se.Findings)
				return errors.New("the server found secrets the CLI missed and refused the upload; nothing was stored")
			case http.StatusUnauthorized:
				return fmt.Errorf("%s; run `openknow login`", se.Message)
			}
		}
		return err
	}
	switch {
	case res.Unchanged:
		fmt.Fprintf(out, "%s No changes since rev %d\n", st.green("✓"), res.Rev)
	case res.Created:
		fmt.Fprintf(out, "%s Shared %s\n", st.green("✓"), st.dim(fmt.Sprintf("(rev %d)", res.Rev)))
	default:
		fmt.Fprintf(out, "%s Updated to rev %d %s\n", st.green("✓"), res.Rev, st.dim("(same link)"))
	}
	st.label(out, "Readers", readersText(res.Team || !plan.private, res.Grants, inviteEmails(res.Invites)))
	st.label(out, "Link", st.accent(res.URL))
	if len(to) > 0 || team {
		fmt.Fprintln(out, st.dim(nextStep(res.URL, to, res.Invites)))
		var before []string
		if prev != nil {
			before = append(inviteEmails(prev.Invites), prev.Grants...)
		}
		if undo := undoText(res.URL, team && plan.private && (prev == nil || !prev.Team), before, to); undo != "" {
			fmt.Fprintln(out, undo)
		}
	} else if !res.Team && plan.private && len(res.Grants)+len(res.Invites) == 0 {
		fmt.Fprintln(out, st.dim("To let others read it: openknow grant "+res.URL+" EMAIL, or --team for every member."))
	}
	return nil
}

// mergeEmails returns a ∪ b, in order, without duplicates.
func mergeEmails(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range append(append([]string{}, a...), b...) {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}
