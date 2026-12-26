package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Status-Labs/openknow/internal/api"
)

// signedIn returns the config and a client, or an error telling the user to
// log in.
func signedIn() (*config, *api.Client, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, nil, err
	}
	if cfg.Token == "" || cfg.Server == "" {
		return nil, nil, errors.New("not signed in; run `openknow login <server>` first")
	}
	return cfg, api.NewClient(cfg.Server, cfg.Token), nil
}

// sharedSessions maps "agent/session id" to the caller's trace, for `list`. Errors
// (offline, signed out) yield nil: list works without a server.
func sharedSessions() map[string]api.TraceInfo {
	_, c, err := signedIn()
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	list, err := c.MyTraces(ctx, "", "")
	if err != nil {
		return nil
	}
	m := make(map[string]api.TraceInfo, len(list))
	for _, t := range list {
		m[t.Agent+"/"+t.SessionID] = t
	}
	return m
}

// existingShare returns the caller's trace for a session, or nil.
func existingShare(ctx context.Context, c *api.Client, agent, sessionID string) (*api.TraceInfo, error) {
	list, err := c.TraceList(ctx, agent, sessionID)
	if err != nil || len(list.Traces) == 0 {
		return nil, err
	}
	return &list.Traces[0], nil
}

// sharePlan is what uploading a session would do.
type sharePlan struct {
	prev    *api.TraceInfo // nil if it isn't shared yet
	private bool           // false on old servers, which show everything to every member
	// Who could read it afterwards, besides the owner.
	team   bool
	grants []string
}

// planShare works out who could read a session once it's uploaded with these
// options, counting anyone it's already shared with.
func planShare(ctx context.Context, c *api.Client, agent, sessionID string, to []string, team bool) (*sharePlan, error) {
	list, err := c.TraceList(ctx, agent, sessionID)
	if err != nil {
		return nil, err
	}
	p := &sharePlan{private: list.PrivateByDefault, team: team || !list.PrivateByDefault, grants: mergeEmails(nil, to)}
	if len(list.Traces) > 0 {
		p.prev = &list.Traces[0]
		p.team = p.team || p.prev.Team
		p.grants = mergeEmails(p.prev.Grants, to)
	} else if list.BotDefaultTeam && len(to) == 0 {
		p.team = true
	}
	return p, nil
}

var (
	traceURLRe = regexp.MustCompile(`/t/([A-Za-z0-9_-]+)`)
	traceIDRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
)

// resolveTrace turns a link, a trace id, a session id or its prefix, or nothing
// (this chat, or the current directory's newest session) into one of the
// caller's traces.
func resolveTrace(ctx context.Context, c *api.Client, ref string) (*api.TraceInfo, error) {
	if ref == "" {
		src, err := openSources()
		if err != nil {
			return nil, err
		}
		defer src.close()
		s, err := src.load("")
		if err != nil {
			return nil, err
		}
		t, err := existingShare(ctx, c, s.Agent, s.SessionID)
		if err == nil && t == nil {
			err = fmt.Errorf("session %s (%s) isn't shared yet; run `openknow share %s`", s.SessionID, truncRunes(s.Title, 40), s.SessionID)
		}
		return t, err
	}
	if m := traceURLRe.FindStringSubmatch(ref); m != nil {
		ref = m[1]
	}
	if !traceIDRe.MatchString(ref) {
		return nil, fmt.Errorf("not a trace link, trace id or session id: %q", ref)
	}
	list, err := c.MyTraces(ctx, "", "")
	if err != nil {
		return nil, err
	}
	return matchTrace(list, ref)
}

// matchTrace finds a trace by its id, its session id or a unique session id prefix.
func matchTrace(list []api.TraceInfo, ref string) (*api.TraceInfo, error) {
	var found *api.TraceInfo
	var n int
	for i := range list {
		if list[i].ID == ref || list[i].SessionID == ref {
			return &list[i], nil
		}
		if strings.HasPrefix(list[i].SessionID, ref) {
			found = &list[i]
			n++
		}
	}
	switch n {
	case 0:
		return nil, fmt.Errorf("you haven't shared anything matching %s on this server", ref)
	case 1:
		return found, nil
	}
	return nil, fmt.Errorf("%s is ambiguous; it matches %d of your shared sessions", ref, n)
}

// splitRefAndEmails separates the optional trace reference from emails.
func splitRefAndEmails(args []string) (string, []string, error) {
	var ref string
	var list emails
	for _, a := range args {
		if strings.Contains(a, "@") && !strings.Contains(a, "/") {
			if err := list.Set(a); err != nil {
				return "", nil, err
			}
			continue
		}
		if ref != "" {
			return "", nil, fmt.Errorf("expected one trace, got %q and %q", ref, a)
		}
		ref = a
	}
	return ref, list, nil
}

// readersText says who can read a trace, in full: it's what people check before
// they upload.
func readersText(team bool, grants []string) string {
	who := strings.Join(grants, ", ")
	switch {
	case team && who != "":
		return "every member of this server, plus " + who
	case team:
		return "every member of this server"
	case who != "":
		return "you and " + who
	}
	return "only you"
}

// undoText is the command that takes back access just given to list and, with
// team, to every member. It's "" if nobody new got access.
func undoText(url string, team bool, before, list []string) string {
	var added []string
	if team {
		added = append(added, "--team")
	}
	for _, e := range list {
		if !slices.Contains(before, e) {
			added = append(added, e)
		}
	}
	if len(added) == 0 {
		return ""
	}
	return "Shared by mistake? Undo: openknow grant " + url + " " + strings.Join(added, " ") + " --revoke"
}

func cmdGrant(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	revoke := fs.Bool("revoke", false, "remove these readers instead of adding them")
	team := fs.Bool("team", false, "every member of the server")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	ref, list, err := splitRefAndEmails(pos)
	if err != nil {
		return err
	}
	if len(list) == 0 && !*team {
		return errors.New("usage: openknow grant [trace] EMAIL...|--team [--revoke]")
	}
	_, c, err := signedIn()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	t, err := resolveTrace(ctx, c, ref)
	if err != nil {
		return err
	}
	req := &api.GrantsRequest{Add: list}
	if *revoke {
		req = &api.GrantsRequest{Remove: list}
	}
	if *team {
		on := !*revoke
		req.Team = &on
	}
	access, err := c.Grants(ctx, t.ID, req)
	if err != nil {
		if api.IsStatus(err, http.StatusConflict) {
			return errors.New("that trace was unshared; unsharing is permanent")
		}
		return err
	}
	st := newStyle(os.Stdout)
	verb := "Granted"
	if *revoke {
		verb = "Revoked"
	}
	who := []string(list)
	if *team {
		who = append(who, "every member")
	}
	fmt.Fprintf(out, "%s %s %s\n", st.green("✓"), verb, strings.Join(who, ", "))
	st.label(out, "Trace", st.bold(t.Title))
	st.label(out, "Readers", readersText(access.Team, access.Grants))
	st.label(out, "Link", st.accent(t.URL))
	if !*revoke {
		fmt.Fprintln(out, st.dim("Send them the link. They'll sign in with their email address."))
		if undo := undoText(t.URL, *team && !t.Team, t.Grants, list); undo != "" {
			fmt.Fprintln(out, undo)
		}
	}
	return nil
}

func cmdUnshare(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("unshare", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errors.New("usage: openknow unshare [trace] [--yes]")
	}
	ref := ""
	if len(pos) == 1 {
		ref = pos[0]
	}
	_, c, err := signedIn()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	t, err := resolveTrace(ctx, c, ref)
	if err != nil {
		return err
	}
	st := newStyle(os.Stdout)
	if t.Unshared {
		fmt.Fprintf(out, "%s %s was already unshared\n", st.green("✓"), st.bold(t.Title))
		return nil
	}
	st.label(out, "Trace", fmt.Sprintf("%s  %s", st.bold(t.Title), st.dim(fmt.Sprintf("(rev %d · %s)", t.Rev, t.URL))))
	st.label(out, "Readers", readersText(t.Team, t.Grants))
	fmt.Fprintln(out, st.yellow("Unsharing is permanent: the link stops working for everyone, including you,"))
	fmt.Fprintln(out, st.yellow("and this session can't be shared again."))
	if !*yes {
		if !isTerminal(os.Stdin) {
			return errors.New("refusing to unshare without confirmation; pass --yes in scripts")
		}
		if !confirm(os.Stdin, out, "Unshare it?") {
			fmt.Fprintln(out, "Cancelled.")
			return nil
		}
	}
	if err := c.Unshare(ctx, t.ID); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s Unshared. %s\n", st.green("✓"), st.dim("If it leaked a secret, rotate it and ask the admin to purge the trace."))
	return nil
}
