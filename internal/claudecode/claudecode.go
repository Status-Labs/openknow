// Package claudecode reads Claude Code's local session files (JSON lines,
// read-only) and converts them to normalized traces.
package claudecode

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Status-Labs/openknow/internal/trace"
)

// Agent is the agent name recorded in traces from this adapter.
const Agent = "claude-code"

// ErrNotFound is returned when no session matches.
var ErrNotFound = errors.New("session not found")

// Dir returns Claude Code's folder: $CLAUDE_CONFIG_DIR, else ~/.claude.
func Dir() string {
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".claude")
}

// Store is Claude Code's projects folder. It holds one folder per directory
// Claude Code was started in, with one <session id>.jsonl file per session.
type Store struct{ dir string }

// Open returns the store under Claude Code's folder.
func Open(dir string) (*Store, error) {
	p := filepath.Join(dir, "projects")
	if _, err := os.Stat(p); err != nil {
		return nil, fmt.Errorf("no Claude Code sessions at %s: %w", p, err)
	}
	return &Store{dir: p}, nil
}

type file struct {
	id, path string
	mod      time.Time
}

// files lists session files matching the glob, newest first.
func (s *Store) files(project string) ([]file, error) {
	paths, err := filepath.Glob(filepath.Join(s.dir, project, "*.jsonl"))
	if err != nil {
		return nil, err
	}
	var out []file
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			out = append(out, file{strings.TrimSuffix(filepath.Base(p), ".jsonl"), p, fi.ModTime()})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].mod.After(out[j].mod) })
	return out, nil
}

// ListSessions returns up to limit sessions, newest first (0 for all), and how
// many there are. Files without any messages are skipped.
func (s *Store) ListSessions(limit int) ([]trace.Session, int, error) {
	files, err := s.files("*")
	if err != nil {
		return nil, 0, err
	}
	total := len(files)
	var out []trace.Session
	for _, f := range files {
		if limit > 0 && len(out) == limit {
			break
		}
		t, err := load(f)
		if err != nil {
			return nil, 0, err
		}
		if len(t.Messages) == 0 {
			total--
			continue
		}
		out = append(out, summary(t))
	}
	return out, total, nil
}

func summary(t *trace.Trace) trace.Session {
	return trace.Session{Agent: Agent, ID: t.SessionID, Title: t.Title, Cwd: t.Cwd, Model: t.Model,
		CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt, MessageCount: len(t.Messages)}
}

// Match returns the ids of the sessions that start with prefix, or only the
// one that equals it.
func (s *Store) Match(prefix string) ([]string, error) {
	files, err := s.files("*")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range files {
		if f.id == prefix {
			return []string{f.id}, nil
		}
		if strings.HasPrefix(f.id, prefix) {
			out = append(out, f.id)
		}
	}
	return out, nil
}

var notAlnum = regexp.MustCompile(`[^A-Za-z0-9]`)

// CurrentSession returns the newest session started in dir.
func (s *Store) CurrentSession(dir string) (trace.Session, error) {
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	files, err := s.files(notAlnum.ReplaceAllString(dir, "-"))
	if err != nil {
		return trace.Session{}, err
	}
	for _, f := range files {
		t, err := load(f)
		if err != nil {
			return trace.Session{}, err
		}
		// Different paths can share a folder name, e.g. /a/b and /a-b.
		if len(t.Messages) > 0 && t.Cwd == dir {
			return summary(t), nil
		}
	}
	return trace.Session{}, fmt.Errorf("%w: no Claude Code sessions in %s", ErrNotFound, dir)
}

// LoadSession loads a full session as a normalized trace.
func (s *Store) LoadSession(id string) (*trace.Trace, error) {
	files, err := s.files("*")
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if f.id == id {
			return load(f)
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
}

// row is one line of a session file, with only the fields used here. The rest,
// such as instructions, reminders and settings, is never shared.
type row struct {
	Type          string    `json:"type"`
	UUID          string    `json:"uuid"`
	Parent        string    `json:"parentUuid"`
	LogicalParent string    `json:"logicalParentUuid"` // across a compaction
	ToolParent    string    `json:"sourceToolAssistantUUID"`
	Timestamp     time.Time `json:"timestamp"`
	Cwd           string    `json:"cwd"`
	Sidechain     bool      `json:"isSidechain"`
	Meta          bool      `json:"isMeta"`
	Compact       bool      `json:"isCompactSummary"`
	APIError      bool      `json:"isApiErrorMessage"`
	Origin        *origin   `json:"origin"`
	AITitle       string    `json:"aiTitle"`
	CustomTitle   string    `json:"customTitle"`
	Message       struct {
		ID      string  `json:"id"`
		Model   string  `json:"model"`
		Content content `json:"content"`
	} `json:"message"`
	Attachment struct {
		Type   string  `json:"type"`
		Mode   string  `json:"commandMode"`
		Meta   bool    `json:"isMeta"`
		Origin *origin `json:"origin"`
		Prompt content `json:"prompt"`
	} `json:"attachment"`
}

type origin struct {
	Kind string `json:"kind"`
}

// human reports whether a prompt was typed by the user. Older versions of
// Claude Code didn't record it.
func (o *origin) human() bool { return o == nil || o.Kind == "" || o.Kind == "human" }

type block struct {
	Type      string  `json:"type"`
	Text      string  `json:"text"`
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Input     any     `json:"input"`
	ToolUseID string  `json:"tool_use_id"`
	ToolName  string  `json:"tool_name"`
	Content   content `json:"content"`
	IsError   bool    `json:"is_error"`
}

// content is either a string or a list of blocks.
type content []block

func (c *content) UnmarshalJSON(data []byte) error {
	var s string
	if json.Unmarshal(data, &s) == nil {
		*c = content{{Type: "text", Text: s}}
		return nil
	}
	var blocks []block
	if json.Unmarshal(data, &blocks) == nil {
		*c = blocks
	}
	return nil // an unknown shape is left out, not fatal
}

func (r *row) message() bool { return r.Type == "user" || r.Type == "assistant" }

func load(f file) (*trace.Trace, error) {
	fh, err := os.Open(f.path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	t, err := parse(fh, f.id)
	if err != nil {
		return nil, fmt.Errorf("read Claude Code session %s: %w", f.id, err)
	}
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = f.mod.UTC()
	}
	return t, nil
}

// Most of a session file is bookkeeping, so lines without any of these are
// skipped before the slower JSON decoding.
var wanted = [][]byte{[]byte(`"uuid"`), []byte(`"aiTitle"`), []byte(`"customTitle"`)}

func readRows(r io.Reader) ([]*row, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	var rows []*row
	for {
		line, err := br.ReadBytes('\n')
		for _, w := range wanted {
			if bytes.Contains(line, w) {
				var v row
				// The last line can be half written while Claude Code is running.
				if json.Unmarshal(line, &v) == nil {
					rows = append(rows, &v)
				}
				break
			}
		}
		if errors.Is(err, io.EOF) {
			return rows, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// parse converts a session file. Only the conversation as the user sees it is
// kept: their prompts, the replies and the tool calls. Thinking, sub-agent
// transcripts, injected context and rewound messages are left out.
func parse(r io.Reader, id string) (*trace.Trace, error) {
	rows, err := readRows(r)
	if err != nil {
		return nil, err
	}
	t := &trace.Trace{SchemaVersion: trace.SchemaVersion, Agent: Agent, SessionID: id, Messages: []trace.Message{}}
	var aiTitle, customTitle, firstPrompt string
	keep := activeBranch(rows)
	tools := map[string][2]int{} // tool call id -> message and tool index
	for _, v := range rows {
		if v.AITitle != "" {
			aiTitle = v.AITitle
		}
		if v.CustomTitle != "" {
			customTitle = v.CustomTitle
		}
		if !keep[v.UUID] || v.UUID == "" {
			continue
		}
		if t.Cwd == "" {
			t.Cwd = trace.CleanText(v.Cwd)
		}
		if !v.Timestamp.IsZero() && v.message() {
			if t.CreatedAt.IsZero() {
				t.CreatedAt = v.Timestamp.UTC()
			}
			t.UpdatedAt = v.Timestamp.UTC()
		}
		addPrompt := func(text string) {
			if text = strings.TrimSpace(text); text == "" {
				return
			}
			if firstPrompt == "" {
				firstPrompt = text
			}
			t.Messages = append(t.Messages, trace.Message{Role: trace.RoleUser, CreatedAt: v.Timestamp.UTC(),
				Text: trace.Truncate(trace.CleanText(text), trace.MaxTextBytes)})
		}
		switch {
		case v.Type == "attachment":
			// Typed while Claude was working.
			if a := v.Attachment; a.Type == "queued_command" && a.Mode == "prompt" && !a.Meta && a.Origin.human() {
				addPrompt(promptText(a.Prompt))
			}
		case v.Type == "user":
			for _, b := range v.Message.Content {
				at, ok := tools[b.ToolUseID]
				if b.Type != "tool_result" || !ok {
					continue
				}
				tool := &t.Messages[at[0]].Tools[at[1]]
				tool.Output = trace.Truncate(trace.CleanText(resultText(b.Content)), trace.MaxToolOutputBytes)
				tool.Error = b.IsError
				tool.Status = "completed"
				if b.IsError {
					tool.Status = "error"
				}
			}
			if !v.Meta && !v.Compact && v.Origin.human() {
				addPrompt(promptText(v.Message.Content))
			}
		case v.Type == "assistant" && !v.APIError:
			if m := v.Message.Model; m != "" && m != "<synthetic>" {
				t.Model = modelName(m)
			}
			for _, b := range v.Message.Content {
				switch b.Type {
				case "text":
					if text := trace.CleanText(b.Text); strings.TrimSpace(text) != "" {
						t.Messages = append(t.Messages, trace.Message{Role: trace.RoleAssistant, CreatedAt: v.Timestamp.UTC(),
							Text: trace.Truncate(text, trace.MaxTextBytes)})
					}
				case "tool_use", "server_tool_use":
					// Calls without text of their own join the reply before them.
					n := len(t.Messages)
					if n == 0 || t.Messages[n-1].Role != trace.RoleAssistant {
						t.Messages = append(t.Messages, trace.Message{Role: trace.RoleAssistant, CreatedAt: v.Timestamp.UTC()})
						n++
					}
					m := &t.Messages[n-1]
					tools[b.ID] = [2]int{n - 1, len(m.Tools)}
					m.Tools = append(m.Tools, trace.Tool{Name: trace.CleanText(b.Name), Input: trace.CleanValue(b.Input)})
				}
			}
		}
	}
	title := customTitle
	if title == "" {
		title = aiTitle
	}
	if title == "" {
		title, _, _ = strings.Cut(firstPrompt, "\n")
		if r := []rune(title); len(r) > 80 {
			title = string(r[:79]) + "…"
		}
	}
	t.Title = trace.CleanText(trace.TitleOrDefault(title))
	return t, nil
}

// activeBranch returns the rows of the conversation as it stands. Rows form a
// tree: editing or rewinding a prompt starts a new branch and leaves the old
// one in the file, so walk up from the last message.
func activeBranch(rows []*row) map[string]bool {
	byID := make(map[string]*row, len(rows))
	last := ""
	for _, v := range rows {
		if v.UUID == "" || v.Sidechain {
			continue
		}
		byID[v.UUID] = v
		if v.message() {
			last = v.UUID
		}
	}
	keep := map[string]bool{}
	replies := map[string]bool{}
	for id := last; id != "" && !keep[id]; {
		v := byID[id]
		if v == nil {
			break
		}
		keep[id] = true
		if v.Type == "assistant" && v.Message.ID != "" {
			replies[v.Message.ID] = true
		}
		if id = v.Parent; id == "" {
			id = v.LogicalParent
		}
	}
	// One reply is stored as a row per block, and parallel tool calls branch
	// off it, so the walk only passes through one of them.
	for _, v := range rows {
		if v.Type == "assistant" && byID[v.UUID] == v && replies[v.Message.ID] {
			keep[v.UUID] = true
		}
	}
	for _, v := range rows {
		if v.Type == "user" && byID[v.UUID] == v && v.ToolParent != "" && keep[v.ToolParent] {
			keep[v.UUID] = true
		}
	}
	return keep
}

var (
	reminderRe = regexp.MustCompile(`(?s)<system-reminder(?:\s[^>]*)?>.*?</system-reminder(?:\s[^>]*)?>`)
	commandRe  = regexp.MustCompile(`(?s)<command-name>(.*?)</command-name>`)
	argsRe     = regexp.MustCompile(`(?s)<command-args>(.*?)</command-args>`)
	bashRe     = regexp.MustCompile(`(?s)^\s*<bash-input>(.*?)</bash-input>`)
	injectedRe = regexp.MustCompile(`^\s*<(?:local-command-|bash-std|task-notification|system-reminder)`)
)

// promptText returns what the user typed, without what Claude Code adds to it:
// reminders carry private instructions such as CLAUDE.md.
func promptText(c content) string {
	var parts []string
	for _, b := range c {
		switch b.Type {
		case "image":
			parts = append(parts, "[image]")
		case "document":
			parts = append(parts, "[document]")
		case "text":
			text := reminderRe.ReplaceAllString(b.Text, "")
			if m := commandRe.FindStringSubmatch(text); m != nil {
				if text = m[1]; text == "/clear" {
					continue // it only starts the session
				}
				if a := argsRe.FindStringSubmatch(b.Text); a != nil {
					text += " " + a[1]
				}
			} else if m := bashRe.FindStringSubmatch(text); m != nil {
				text = "! " + m[1]
			} else if injectedRe.MatchString(text) {
				continue
			}
			if text = strings.TrimSpace(text); text != "" {
				parts = append(parts, text)
			}
		}
	}
	return strings.Join(parts, "\n\n")
}

func resultText(c content) string {
	var parts []string
	for _, b := range c {
		switch b.Type {
		case "text":
			parts = append(parts, strings.TrimRight(reminderRe.ReplaceAllString(b.Text, ""), "\n"))
		case "tool_reference":
			parts = append(parts, b.ToolName)
		default:
			parts = append(parts, "["+b.Type+"]")
		}
	}
	return strings.Join(parts, "\n")
}

// modelName adds the provider, as OpenCode does, so stats count them together.
func modelName(m string) string {
	if strings.HasPrefix(m, "claude-") {
		return "anthropic/" + m
	}
	return trace.CleanText(m)
}
