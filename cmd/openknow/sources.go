package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"

	"github.com/Status-Labs/openknow/internal/claudecode"
	"github.com/Status-Labs/openknow/internal/opencode"
	"github.com/Status-Labs/openknow/internal/trace"
)

// source reads one coding agent's local sessions.
type source interface {
	// ListSessions returns the newest sessions (all if limit is 0) and how many there are.
	ListSessions(limit int) ([]trace.Session, int, error)
	Match(prefix string) ([]string, error)
	CurrentSession(dir string) (trace.Session, error)
	LoadSession(id string) (*trace.Trace, error)
}

type openCode struct{ *opencode.DB }

func (o openCode) ListSessions(limit int) ([]trace.Session, int, error) {
	all, err := o.DB.ListSessions()
	total := len(all)
	if limit > 0 && total > limit {
		all = all[:limit]
	}
	return all, total, err
}

// sources is every agent with sessions on this machine.
type sources struct {
	all   []source
	close func()
}

func openSources() (*sources, error) {
	s := &sources{close: func() {}}
	db, err := opencode.Open(opencode.DBPath())
	switch {
	case err == nil:
		s.all = append(s.all, openCode{db})
		s.close = func() { db.Close() } //nolint:errcheck // read-only
	case !errors.Is(err, fs.ErrNotExist) || os.Getenv("OPENCODE_DB") != "":
		return nil, err
	}
	store, err := claudecode.Open(claudecode.Dir())
	switch {
	case err == nil:
		s.all = append(s.all, store)
	case !errors.Is(err, fs.ErrNotExist):
		s.close()
		return nil, err
	}
	if len(s.all) == 0 {
		return nil, fmt.Errorf("no sessions found: looked for OpenCode at %s and Claude Code in %s (set OPENCODE_DB or CLAUDE_CONFIG_DIR if yours are elsewhere)",
			opencode.DBPath(), claudecode.Dir())
	}
	return s, nil
}

func newestFirst(list []trace.Session) {
	sort.SliceStable(list, func(i, j int) bool { return list[i].UpdatedAt.After(list[j].UpdatedAt) })
}

func (s *sources) list(limit int) ([]trace.Session, int, error) {
	var out []trace.Session
	var total int
	for _, src := range s.all {
		list, n, err := src.ListSessions(limit)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, list...)
		total += n
	}
	newestFirst(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, total, nil
}

// chatVars are set by the agents in the shells they run, so a command run from
// a chat knows which session it's in.
var chatVars = []string{"CLAUDE_CODE_SESSION_ID", "OPENCODE_SESSION_ID"}

// load loads the session with the given id or unique prefix. Without one it's
// the chat this runs in, or else the newest session in the current directory.
func (s *sources) load(ref string) (*trace.Trace, error) {
	if ref = strings.TrimSpace(ref); ref != "" {
		return s.find(ref)
	}
	var chat *trace.Trace
	for _, name := range chatVars {
		id := os.Getenv(name)
		if id == "" {
			continue
		}
		t, err := s.find(id)
		if err != nil {
			// Never fall back to another session: it could be the wrong one to share.
			return nil, fmt.Errorf("can't find the chat this runs in (%s): %w", name, err)
		}
		// Both are set when one agent runs inside the other; the active one is newer.
		if chat == nil || t.UpdatedAt.After(chat.UpdatedAt) {
			chat = t
		}
	}
	if chat != nil {
		return chat, nil
	}

	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	var found []trace.Session
	from := map[string]source{}
	for _, src := range s.all {
		sess, err := src.CurrentSession(cwd)
		if errors.Is(err, opencode.ErrNotFound) || errors.Is(err, claudecode.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		found = append(found, sess)
		from[sess.ID] = src
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("no sessions in %s (run `openknow list`, or pass a session id)", cwd)
	}
	newestFirst(found)
	return from[found[0].ID].LoadSession(found[0].ID)
}

func (s *sources) find(ref string) (*trace.Trace, error) {
	var ids []string
	var from source
	for _, src := range s.all {
		m, err := src.Match(ref)
		if err != nil {
			return nil, err
		}
		if len(m) > 0 {
			from = src
		}
		ids = append(ids, m...)
	}
	switch len(ids) {
	case 0:
		return nil, fmt.Errorf("no session matches %q (run `openknow list`)", ref)
	case 1:
		return from.LoadSession(ids[0])
	}
	return nil, fmt.Errorf("session id %q is ambiguous; it matches %d sessions: %s",
		ref, len(ids), strings.Join(ids[:min(len(ids), 5)], ", "))
}
