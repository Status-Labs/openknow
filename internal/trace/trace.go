// Package trace defines the normalized, agent-neutral trace format shared by
// the CLI and the server.
package trace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// SchemaVersion is the current trace snapshot format version.
const SchemaVersion = 1

// Trace is one coding-agent session. A snapshot of it is what gets uploaded.
//
// ID, Rev, OwnerEmail and UploadedAt are assigned by the server and are not
// part of the content hash.
type Trace struct {
	SchemaVersion int       `json:"schema_version"`
	ID            string    `json:"id,omitempty"`
	Rev           int       `json:"rev,omitempty"`
	OwnerEmail    string    `json:"owner_email,omitempty"`
	UploadedAt    time.Time `json:"uploaded_at,omitzero"`
	Agent         string    `json:"agent"`
	SessionID     string    `json:"session_id"`
	Title         string    `json:"title"`
	Cwd           string    `json:"cwd"`
	Model         string    `json:"model"`
	NoteType      string    `json:"note_type,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Messages      []Message `json:"messages"`
}

// NoteAgent marks a trace as a note: a short write-up of something learned, held
// as one assistant message. NoteType says which kind, and Cwd is the project name.
const NoteAgent = "note"

// MaxNoteBytes caps a note's text.
const MaxNoteBytes = 20 << 10

// NoteTypes are the kinds of notes and what readers see.
var NoteTypes = map[string]string{
	"bug":          "Bug solved",
	"breakthrough": "Breakthrough",
	"lesson":       "Lesson learned",
}

// IsNote reports whether t is a note rather than a session.
func (t *Trace) IsNote() bool { return t.Agent == NoteAgent }

// Role of a message.
const (
	RoleUser      = "user"
	RoleAssistant = "assistant"
)

// Message is one user or assistant turn. Assistant turns may carry tool calls.
type Message struct {
	Role      string    `json:"role"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"created_at"`
	Tools     []Tool    `json:"tools,omitempty"`
}

// Tool is one tool call made by the assistant.
type Tool struct {
	Name   string `json:"name"`
	Status string `json:"status,omitempty"`
	// Input keeps its native JSON shape (objects, arrays, strings) so that
	// redaction sees real newlines and the viewer can pick out known fields.
	Input  any    `json:"input,omitempty"`
	Output string `json:"output"`
	Error  bool   `json:"error,omitempty"`
}

// content is the subset of Trace that the content hash covers.
type content struct {
	SchemaVersion int       `json:"schema_version"`
	Agent         string    `json:"agent"`
	SessionID     string    `json:"session_id"`
	Title         string    `json:"title"`
	Cwd           string    `json:"cwd"`
	Model         string    `json:"model"`
	NoteType      string    `json:"note_type,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	Messages      []Message `json:"messages"`
}

// ContentHash returns the hex sha256 of the canonical JSON of the trace's
// content. Server-assigned fields and UpdatedAt are excluded, so re-sharing an
// unchanged session yields the same hash. encoding/json sorts map keys, which
// makes the encoding deterministic for decoded JSON inputs.
func (t *Trace) ContentHash() (string, error) {
	b, err := json.Marshal(content{
		SchemaVersion: t.SchemaVersion,
		Agent:         t.Agent,
		SessionID:     t.SessionID,
		Title:         t.Title,
		Cwd:           t.Cwd,
		Model:         t.Model,
		NoteType:      t.NoteType,
		CreatedAt:     t.CreatedAt.UTC(),
		Messages:      t.Messages,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// ToolCount returns the number of tool calls across all messages.
func (t *Trace) ToolCount() int {
	n := 0
	for _, m := range t.Messages {
		n += len(m.Tools)
	}
	return n
}
