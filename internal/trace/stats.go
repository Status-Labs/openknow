package trace

import (
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Agents the server accepts. Every trace is tagged with the coding agent that
// produced it, so stats can be broken down by agent later.
var Agents = map[string]string{
	"opencode":    "OpenCode",
	"claude-code": "Claude Code",
	"codex":       "Codex",
}

// Stats is a small summary of one revision, stored next to it in Postgres.
type Stats struct {
	Messages          int            `json:"messages"`
	UserMessages      int            `json:"user_messages"`
	AssistantMessages int            `json:"assistant_messages"`
	ToolCalls         int            `json:"tool_calls"`
	ToolErrors        int            `json:"tool_errors"`
	Tools             map[string]int `json:"tools,omitempty"`      // calls per tool name
	TextChars         int            `json:"text_chars"`           // prompt and reply text
	Redactions        map[string]int `json:"redactions,omitempty"` // markers per rule
	Model             string         `json:"model,omitempty"`
	StartedAt         time.Time      `json:"started_at,omitzero"`
	EndedAt           time.Time      `json:"ended_at,omitzero"`
	DurationSeconds   int64          `json:"duration_seconds,omitempty"`
}

var markerRe = regexp.MustCompile(`\[REDACTED:([a-z0-9_-]+)\]`)

// StandInRe matches what replaces a personal detail, such as [EMAIL_1].
var StandInRe = regexp.MustCompile(`\[(EMAIL|CARD|IBAN|PERSON|USER|HOST|NAME)_([0-9]{1,6})\]`)

// ComputeStats summarizes t. Redactions are counted from the markers already
// in the (redacted) text, so no secret or client claim is involved.
func (t *Trace) ComputeStats() Stats {
	s := Stats{Messages: len(t.Messages), Model: t.Model, StartedAt: t.CreatedAt, EndedAt: t.UpdatedAt}
	count := func(text string) {
		for _, m := range append(markerRe.FindAllStringSubmatch(text, -1), StandInRe.FindAllStringSubmatch(text, -1)...) {
			if s.Redactions == nil {
				s.Redactions = map[string]int{}
			}
			s.Redactions[strings.ToLower(m[1])]++
		}
	}
	count(t.Title)
	for _, m := range t.Messages {
		switch m.Role {
		case RoleUser:
			s.UserMessages++
		case RoleAssistant:
			s.AssistantMessages++
		}
		s.TextChars += utf8.RuneCountInString(m.Text)
		count(m.Text)
		for _, tool := range m.Tools {
			s.ToolCalls++
			if tool.Error {
				s.ToolErrors++
			}
			if s.Tools == nil {
				s.Tools = map[string]int{}
			}
			s.Tools[tool.Name]++
			count(tool.Output)
			countAny(tool.Input, count)
		}
	}
	if !s.StartedAt.IsZero() && s.EndedAt.After(s.StartedAt) {
		s.DurationSeconds = int64(s.EndedAt.Sub(s.StartedAt).Seconds())
	}
	return s
}

func countAny(v any, count func(string)) {
	switch x := v.(type) {
	case string:
		count(x)
	case map[string]any:
		for _, e := range x {
			countAny(e, count)
		}
	case []any:
		for _, e := range x {
			countAny(e, count)
		}
	}
}
