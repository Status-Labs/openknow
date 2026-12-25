package trace

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits on stored string sizes; longer values are truncated with a marker.
const (
	MaxToolInputBytes  = 20_000
	MaxToolOutputBytes = 50_000
	MaxTextBytes       = 200_000
)

// Session is a local session as the CLI lists it, before it's loaded.
type Session struct {
	Agent        string
	ID           string
	Title        string
	Cwd          string
	Model        string
	CreatedAt    time.Time
	UpdatedAt    time.Time
	MessageCount int
}

// CleanValue cleans and caps the strings inside decoded JSON tool input.
func CleanValue(v any) any {
	switch x := v.(type) {
	case string:
		return Truncate(CleanText(x), MaxToolInputBytes)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = CleanValue(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = CleanValue(item)
		}
		return out
	default:
		return v
	}
}

// CleanText drops NUL bytes and invalid UTF-8, which Postgres can't store.
func CleanText(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return s
}

// Truncate caps s at limit bytes on a rune boundary and appends a marker.
func Truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("\n…[truncated %d bytes]", len(s)-cut)
}

// TitleOrDefault returns s, or a placeholder if it's blank.
func TitleOrDefault(s string) string {
	if strings.TrimSpace(s) == "" {
		return "Untitled session"
	}
	return s
}
