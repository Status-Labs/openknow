package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// WeMailConfig says how to send through a WeMail server's HTTP API.
type WeMailConfig struct {
	URL     string // the server, like https://wemail.now
	APIKey  string
	InboxID string // ibx_…; mail comes from this inbox's address
	// VercelBypass gets past Vercel's deployment protection, for a WeMail
	// server that isn't public. Optional.
	VercelBypass string
}

// WeMailMailer sends mail through WeMail's HTTP API.
type WeMailMailer struct {
	cfg      WeMailConfig
	endpoint string
	client   *http.Client
}

// NewWeMailMailer checks cfg and returns a mailer for it.
func NewWeMailMailer(cfg WeMailConfig) (*WeMailMailer, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("OPENKNOW_WEMAIL_URL must be an https:// URL")
	}
	if cfg.APIKey == "" || cfg.InboxID == "" {
		return nil, errors.New("OPENKNOW_WEMAIL_API_KEY and OPENKNOW_WEMAIL_INBOX_ID are required with OPENKNOW_WEMAIL_URL")
	}
	return &WeMailMailer{
		cfg:      cfg,
		endpoint: u.JoinPath("/api/v1/messages").String(),
		client: &http.Client{
			Timeout: 30 * time.Second,
			// A redirect means a login page, not the API. Following it could turn
			// an unsent message into a 200.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (m *WeMailMailer) SendLoginLink(ctx context.Context, to, link string) error {
	body, err := json.Marshal(map[string]any{
		"inbox_id": m.cfg.InboxID,
		"to":       []string{to},
		"subject":  loginSubject,
		"text":     loginText(link),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+m.cfg.APIKey)
	req.Header.Set("Content-Type", "application/json")
	if m.cfg.VercelBypass != "" {
		req.Header.Set("x-vercel-protection-bypass", m.cfg.VercelBypass)
	}
	res, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("send through WeMail: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusCreated {
		return nil
	}
	var reply struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 4<<10)).Decode(&reply)
	// WeMail can quote a refused link, which holds the sign-in token: keep it
	// out of the logs.
	if reply.Error == "" || strings.Contains(reply.Error, "://") {
		return fmt.Errorf("WeMail refused the message: %s", res.Status)
	}
	return fmt.Errorf("WeMail refused the message: %s: %s", res.Status, reply.Error)
}
