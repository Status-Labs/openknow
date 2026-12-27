// Package api holds the REST types shared by the CLI and the server, plus a
// small client for the CLI.
package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Status-Labs/openknow/internal/redact"
	"github.com/Status-Labs/openknow/internal/trace"
)

// MaxUploadBytes caps both the compressed and decompressed upload body.
const MaxUploadBytes = 10 << 20

// UploadRequest is the body of POST /api/traces.
type UploadRequest struct {
	Trace  *trace.Trace `json:"trace"`
	Grants []string     `json:"grants,omitempty"`
	// Team lets every member read the trace. Leaving it out never takes that
	// access away; use GrantsRequest for that.
	Team bool `json:"team,omitempty"`
}

// UploadResponse is returned by POST /api/traces.
type UploadResponse struct {
	ID        string   `json:"id"`
	Rev       int      `json:"rev"`
	URL       string   `json:"url"`
	Created   bool     `json:"created"`   // first share of this session
	Unchanged bool     `json:"unchanged"` // content matched the current revision
	Grants    []string `json:"grants"`
	Invites   []Invite `json:"invites,omitempty"`
	Team      bool     `json:"team"`
}

// Invite is someone the owner added who can't read the trace yet: they have to
// accept, and then the owner has to approve.
type Invite struct {
	Email    string `json:"email"`
	Accepted bool   `json:"accepted"` // waiting for the owner's approval
	Emailed  bool   `json:"emailed"`  // the server emailed them the link
}

// Me is returned by GET /api/me.
type Me struct {
	Email string `json:"email"`
	Role  string `json:"role"` // guest, member or admin
	Kind  string `json:"kind"` // person or bot
}

// TraceInfo describes one of the caller's own traces (GET /api/traces).
type TraceInfo struct {
	ID        string    `json:"id"`
	URL       string    `json:"url"`
	Agent     string    `json:"agent"`
	SessionID string    `json:"session_id"`
	Title     string    `json:"title"`
	Rev       int       `json:"rev"`
	Messages  int       `json:"messages"`
	UpdatedAt time.Time `json:"updated_at"`
	Unshared  bool      `json:"unshared"`
	Grants    []string  `json:"grants"`
	Invites   []Invite  `json:"invites,omitempty"`
	Team      bool      `json:"team"`
}

// TraceList is returned by GET /api/traces.
type TraceList struct {
	Traces []TraceInfo `json:"traces"`
	// PrivateByDefault is false on servers from before v0.3, which show every
	// share to all members whatever the CLI asks for.
	PrivateByDefault bool `json:"private_by_default"`
	// BotDefaultTeam means the caller is a bot, so a new trace of theirs goes to
	// the team unless they name someone: nobody could read it otherwise.
	BotDefaultTeam bool `json:"bot_default_team,omitempty"`
	// ApproveReaders means that people the caller adds have to accept, and then be
	// approved, before they can read. On older servers they can read right away.
	ApproveReaders bool `json:"approve_readers,omitempty"`
}

// GrantsRequest is the body of POST /api/traces/{id}/grants.
type GrantsRequest struct {
	Add    []string `json:"add,omitempty"`
	Remove []string `json:"remove,omitempty"`
	// Approve lets people who accepted read the trace.
	Approve []string `json:"approve,omitempty"`
	Team    *bool    `json:"team,omitempty"` // nil leaves team access as it is
}

// GrantsResponse says who can read a trace after a change.
type GrantsResponse struct {
	Grants  []string `json:"grants"`
	Invites []Invite `json:"invites,omitempty"`
	Team    bool     `json:"team"`
}

// Error is the JSON error body for non-2xx responses.
type Error struct {
	Error    string           `json:"error"`
	Findings []redact.Finding `json:"findings,omitempty"`
}

// StatusError is returned by the client for non-2xx responses.
type StatusError struct {
	Status   int
	Message  string
	Findings []redact.Finding
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("server: %s (HTTP %d)", e.Message, e.Status)
}

// Client calls the OpenKnow server.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewClient returns a client with sane timeouts.
func NewClient(baseURL, token string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		HTTP:    &http.Client{Timeout: 60 * time.Second},
	}
}

// Me returns the identity behind the token.
func (c *Client) Me(ctx context.Context) (*Me, error) {
	var out Me
	return &out, c.do(ctx, http.MethodGet, "/api/me", nil, &out)
}

// Upload sends a redacted trace snapshot.
func (c *Client) Upload(ctx context.Context, req *UploadRequest) (*UploadResponse, error) {
	var out UploadResponse
	return &out, c.do(ctx, http.MethodPost, "/api/traces", req, &out)
}

// MyTraces lists the caller's traces, optionally filtered by agent and
// session id.
func (c *Client) MyTraces(ctx context.Context, agent, sessionID string) ([]TraceInfo, error) {
	out, err := c.TraceList(ctx, agent, sessionID)
	return out.Traces, err
}

// TraceList is MyTraces with what the server says about itself.
func (c *Client) TraceList(ctx context.Context, agent, sessionID string) (*TraceList, error) {
	q := url.Values{}
	if agent != "" {
		q.Set("agent", agent)
	}
	if sessionID != "" {
		q.Set("session_id", sessionID)
	}
	var out TraceList
	path := "/api/traces"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return &out, c.do(ctx, http.MethodGet, path, nil, &out)
}

// Grants changes who can read one of the caller's traces.
func (c *Client) Grants(ctx context.Context, id string, req *GrantsRequest) (*GrantsResponse, error) {
	var out GrantsResponse
	return &out, c.do(ctx, http.MethodPost, "/api/traces/"+id+"/grants", req, &out)
}

// Unshare permanently unshares one of the caller's traces.
func (c *Client) Unshare(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/api/traces/"+id+"/unshare", nil, nil)
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	gz := false
	if body != nil {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if err := json.NewEncoder(zw).Encode(body); err != nil {
			return err
		}
		if err := zw.Close(); err != nil {
			return err
		}
		if buf.Len() > MaxUploadBytes {
			return fmt.Errorf("upload is %d MB compressed; the limit is %d MB", buf.Len()>>20, MaxUploadBytes>>20)
		}
		rd, gz = &buf, true
	}
	p, query, _ := strings.Cut(path, "?")
	u, err := url.JoinPath(c.BaseURL, p)
	if err != nil {
		return fmt.Errorf("bad server URL %q: %w", c.BaseURL, err)
	}
	if query != "" {
		u += "?" + query
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if gz {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("can't reach %s: %w", c.BaseURL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e Error
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			e.Error = http.StatusText(resp.StatusCode)
		}
		return &StatusError{Status: resp.StatusCode, Message: e.Error, Findings: e.Findings}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("unexpected response from server: %w", err)
	}
	return nil
}

// IsStatus reports whether err is a StatusError with the given status.
func IsStatus(err error, status int) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == status
}
