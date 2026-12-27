package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Status-Labs/openknow/internal/redact"
	"github.com/Status-Labs/openknow/internal/trace"
)

// cmdNote uploads a short write-up. It's private until shared, like a session.
func cmdNote(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("note", flag.ContinueOnError)
	kind := fs.String("type", "", "bug, breakthrough or lesson")
	title := fs.String("title", "", "one line that says what it's about")
	project := fs.String("project", "", "project name (default: this repository or directory)")
	dryRun := fs.Bool("dry-run", false, "show the redacted note; upload nothing")
	yes := fs.Bool("yes", false, "save without asking for confirmation")
	team := fs.Bool("team", false, "let every member of the server read it")
	var to emails
	fs.Var(&to, "to", "email to share with (repeatable or comma-separated)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || trace.NoteTypes[*kind] == "" || strings.TrimSpace(*title) == "" {
		return errors.New("usage: openknow note FILE.md --type bug|breakthrough|lesson --title TITLE [--to EMAIL] [--team] [--dry-run]")
	}
	text, err := readNote(pos[0])
	if err != nil {
		return err
	}
	if *project == "" {
		*project = projectName()
	}
	now := time.Now().UTC()
	note := &trace.Trace{
		SchemaVersion: trace.SchemaVersion, Agent: trace.NoteAgent, NoteType: *kind,
		Title: strings.TrimSpace(trace.CleanText(*title)), Cwd: *project, UpdatedAt: now,
		Messages: []trace.Message{{Role: trace.RoleAssistant, Text: text}},
	}
	note.SessionID = noteID(note)
	known, err := privateNames()
	if err != nil {
		return err
	}
	red, findings := redact.Trace(note, known...)

	st := newStyle(os.Stdout)
	st.label(out, "Note", fmt.Sprintf("%s  %s", st.bold(red.Title), st.dim(fmt.Sprintf("(%s · %s)", trace.NoteTypes[*kind], red.Cwd))))
	if !*dryRun {
		return upload(red, findings, to, *team, *yes, os.Stdin, out)
	}
	printFindings(out, st, findings)
	st.label(out, "Readers", previewReaders(red, to, *team))
	fmt.Fprintf(out, "\n%s\n\n%s\n", red.Messages[0].Text, st.green("Nothing was uploaded."))
	return nil
}

func readNote(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, trace.MaxNoteBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > trace.MaxNoteBytes {
		return "", fmt.Errorf("a note can be at most %d KB; keep it to the problem, the cause, the fix and the lesson", trace.MaxNoteBytes>>10)
	}
	text := strings.TrimSpace(trace.CleanText(string(data)))
	if text == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return text, nil
}

// noteID is derived from the content, so saving the same note twice (after a
// network error, say) doesn't create two.
func noteID(t *trace.Trace) string {
	h := sha256.Sum256([]byte(strings.Join([]string{t.NoteType, t.Title, t.Cwd, t.Messages[0].Text}, "\x00")))
	return "note_" + hex.EncodeToString(h[:12])
}

// projectName is the name of the repository, or else the directory, this runs in.
// Only the name: the full path says more than a reader needs.
func projectName() string {
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	for dir := cwd; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return filepath.Base(dir)
		}
		if dir == filepath.Dir(dir) {
			return filepath.Base(cwd)
		}
	}
}
