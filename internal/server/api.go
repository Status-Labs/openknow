package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/Status-Labs/openknow/internal/api"
	"github.com/Status-Labs/openknow/internal/redact"
	"github.com/Status-Labs/openknow/internal/trace"
)

const (
	maxSearchBytes = 500_000
	maxErrorBytes  = 2_000 // of each failed tool call, for search
	maxGrants      = 50
)

func (s *Server) handleMe(w http.ResponseWriter, _ *http.Request, u *apiUser) {
	writeJSON(w, http.StatusOK, api.Me{Email: u.Email, Role: u.Role, Kind: u.Kind})
}

func (s *Server) handleMyTraces(w http.ResponseWriter, r *http.Request, u *apiUser) {
	q := r.URL.Query()
	rows, err := s.db.OwnTraces(r.Context(), u.Email, q.Get("agent"), q.Get("session_id"))
	if err != nil {
		s.log.Error("list own traces", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := api.TraceList{Traces: []api.TraceInfo{}, PrivateByDefault: true,
		BotDefaultTeam: u.Kind == KindBot, ApproveReaders: u.Kind != KindBot}
	for _, t := range rows {
		out.Traces = append(out.Traces, api.TraceInfo{
			ID: t.ID, URL: s.url("/t/" + t.ID), Agent: t.Agent, SessionID: t.SessionID, Title: t.Title,
			Rev: t.CurrentRev, Messages: t.Messages, UpdatedAt: t.UpdatedAt, Unshared: t.Revoked, Grants: nonNil(t.Grants), Invites: t.Invites, Team: t.Team,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// parseGrants validates and normalizes reader emails.
func parseGrants(list []string) ([]string, error) {
	if len(list) > maxGrants {
		return nil, fmt.Errorf("at most %d readers per request", maxGrants)
	}
	var out []string
	for _, g := range list {
		email, ok := validEmail(g)
		if !ok {
			return nil, fmt.Errorf("not an email address: %q", g)
		}
		out = append(out, email)
	}
	return out, nil
}

func (s *Server) handleGrants(w http.ResponseWriter, r *http.Request, u *apiUser) {
	var req api.GrantsRequest
	if err := readJSON(w, r, &req, 64<<10); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	add, err := parseGrants(req.Add)
	if err == nil {
		req.Remove, err = parseGrants(req.Remove)
	}
	if err == nil {
		req.Approve, err = parseGrants(req.Approve)
	}
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	access, err := s.db.UpdateAccess(r.Context(), r.PathValue("id"), u.Email, accessChange{Add: add, Approve: req.Approve, Remove: req.Remove, Team: req.Team})
	if s.traceOpError(w, err) {
		return
	}
	s.notifyAccess(r.Context(), r.PathValue("id"), u.Email, &access)
	writeJSON(w, http.StatusOK, api.GrantsResponse{Grants: nonNil(access.Grants), Invites: access.Invites, Team: access.Team})
}

func (s *Server) handleUnshare(w http.ResponseWriter, r *http.Request, u *apiUser) {
	err := s.db.Unshare(r.Context(), r.PathValue("id"), u.Email, u.Role == RoleAdmin)
	if s.traceOpError(w, err) {
		return
	}
	s.log.Info("trace unshared", "trace", r.PathValue("id"))
	w.WriteHeader(http.StatusNoContent)
}

// traceOpError writes the response for a failed owner-only trace operation.
// Someone else's trace is a 404, the same as a missing one.
func (s *Server) traceOpError(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, errNotFound):
		writeJSONError(w, http.StatusNotFound, "no such trace of yours")
	case errors.Is(err, errRevoked):
		writeJSONError(w, http.StatusConflict, "this trace was unshared; unsharing is permanent")
	case errors.Is(err, errNotAccepted):
		writeJSONError(w, http.StatusUnprocessableEntity, "they haven't accepted an invitation yet, so there's nothing to approve")
	default:
		s.log.Error("trace operation", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
	}
	return true
}

// readJSON decodes a possibly gzipped JSON body into v, capping both the
// compressed and the decompressed size at max bytes.
func readJSON(w http.ResponseWriter, r *http.Request, v any, max int64) error {
	body := io.Reader(http.MaxBytesReader(w, r.Body, max))
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(body)
		if err != nil {
			return fmt.Errorf("%w: invalid gzip body", errBadRequest)
		}
		defer zr.Close()
		body = zr
	}
	data, err := io.ReadAll(io.LimitReader(body, max+1))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return errTooLarge
		}
		return fmt.Errorf("%w: couldn't read body", errBadRequest)
	}
	if int64(len(data)) > max {
		return errTooLarge
	}
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(v); err != nil {
		return fmt.Errorf("%w: invalid JSON: %v", errBadRequest, err)
	}
	return nil
}

func readUpload(w http.ResponseWriter, r *http.Request) (*api.UploadRequest, error) {
	var req api.UploadRequest
	return &req, readJSON(w, r, &req, api.MaxUploadBytes)
}

var errTooLarge = errors.New("upload too large")

func validateTrace(t *trace.Trace) error {
	switch {
	case t == nil:
		return errors.New("missing trace")
	case t.SchemaVersion != trace.SchemaVersion:
		return fmt.Errorf("unsupported schema_version %d (this server speaks %d; update the CLI)", t.SchemaVersion, trace.SchemaVersion)
	case t.Agent == "":
		return errors.New("agent is required")
	case t.IsNote():
		if err := validateNote(t); err != nil {
			return err
		}
	case t.NoteType != "":
		return errors.New("note_type is only for notes")
	case trace.Agents[t.Agent] == "":
		return fmt.Errorf("unknown agent %q", t.Agent)
	}
	if t.SessionID == "" || len(t.SessionID) > 200 {
		return errors.New("session_id is required")
	}
	for i, m := range t.Messages {
		if m.Role != trace.RoleUser && m.Role != trace.RoleAssistant {
			return fmt.Errorf("message %d: invalid role %q", i+1, m.Role)
		}
	}
	return nil
}

func validateNote(t *trace.Trace) error {
	switch {
	case trace.NoteTypes[t.NoteType] == "":
		return fmt.Errorf("unknown note type %q", t.NoteType)
	case strings.TrimSpace(t.Title) == "":
		return errors.New("a note needs a title")
	case len(t.Messages) != 1 || t.Messages[0].Role != trace.RoleAssistant || len(t.Messages[0].Tools) > 0:
		return errors.New("a note is one assistant message without tool calls")
	case strings.TrimSpace(t.Messages[0].Text) == "":
		return errors.New("a note needs text")
	case len(t.Messages[0].Text) > 2*trace.MaxNoteBytes: // redaction markers can make it longer
		return errors.New("the note is too long")
	}
	return nil
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request, u *apiUser) {
	if !canUpload(u.Role) {
		writeJSONError(w, http.StatusForbidden, "guests can't share traces; ask an admin to make you a member")
		return
	}
	req, err := readUpload(w, r)
	switch {
	case errors.Is(err, errTooLarge):
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("upload exceeds %d MB", api.MaxUploadBytes>>20))
		return
	case err != nil:
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	t := req.Trace
	if err := validateTrace(t); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Second line of defense: the CLI already redacted. Any hit here means the
	// client missed something, so refuse rather than store it.
	red, findings := redact.Trace(t)
	if findings = redact.Secrets(findings); len(findings) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, api.Error{
			Error:    fmt.Sprintf("upload rejected: %d unredacted secret(s) found; update the CLI and run `openknow share --dry-run`", len(findings)),
			Findings: findings,
		})
		return
	}
	// Without IP addresses, public keys, email addresses and the like, which older
	// CLIs leave in.
	t = red

	grants, err := parseGrants(req.Grants)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Server-managed fields are never trusted from the client.
	t.ID, t.Rev, t.OwnerEmail = "", 0, ""
	hash, err := t.ContentHash()
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "couldn't hash trace")
		return
	}

	put := func(ctx context.Context, id string, rev int) (string, int, error) {
		snap := *t
		snap.ID, snap.Rev, snap.OwnerEmail, snap.UploadedAt = id, rev, u.Email, s.now().UTC()
		data, err := json.Marshal(&snap)
		if err != nil {
			return "", 0, err
		}
		key := objectKey(t, id, rev, u.Email, snap.UploadedAt)
		return key, len(data), s.objects.Put(ctx, key, data)
	}

	// Bots can't sign in, so a private trace of theirs that's shared with nobody
	// would be lost. Those start out shared with the team instead.
	newTeam := req.Team || (u.Kind == KindBot && len(grants) == 0)
	res, err := s.db.SaveSnapshot(r.Context(), u.Email, randomToken(16), t, hash, searchText(t), grants, req.Team, newTeam, put)
	switch {
	case errors.Is(err, errRevoked):
		writeJSONError(w, http.StatusConflict, "this session was unshared; unsharing is permanent")
		return
	case err != nil:
		s.log.Error("save snapshot", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "couldn't store the trace; please try again")
		return
	}
	s.notifyAccess(r.Context(), res.ID, u.Email, &res.traceAccess)
	status := http.StatusOK
	if res.Created {
		status = http.StatusCreated
	}
	writeJSON(w, status, api.UploadResponse{
		ID: res.ID, Rev: res.Rev, URL: s.url("/t/" + res.ID),
		Created: res.Created, Unchanged: res.Unchanged, Grants: nonNil(res.Grants), Invites: res.Invites, Team: res.Team,
	})
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// searchText is what the full-text index covers: title, message text, tool names
// and arguments, and what failed tool calls printed. It's capped in size, with the
// errors last.
func searchText(t *trace.Trace) string {
	var b strings.Builder
	add := func(s string) {
		if b.Len() < maxSearchBytes {
			b.WriteString(s)
			b.WriteByte('\n')
		}
	}
	add(t.Title)
	for _, m := range t.Messages {
		add(m.Text)
		for _, tool := range m.Tools {
			add(tool.Name)
			add(toolInput(tool))
		}
	}
	for _, m := range t.Messages {
		for _, tool := range m.Tools {
			if tool.Error {
				add(trace.Truncate(tool.Output, maxErrorBytes))
			}
		}
	}
	out := b.String()
	if len(out) > maxSearchBytes {
		out = strings.ToValidUTF8(out[:maxSearchBytes], "")
	}
	return out
}
