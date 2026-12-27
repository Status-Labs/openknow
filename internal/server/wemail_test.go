package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testLink = "https://openknow.example.com/auth?token=sekrit"

func testWeMail(t *testing.T, h http.HandlerFunc) *WeMailMailer {
	t.Helper()
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	m, err := NewWeMailMailer(WeMailConfig{URL: ts.URL + "/", APIKey: "wm_test", InboxID: "ibx_1", VercelBypass: "pass"})
	if err != nil {
		t.Fatal(err)
	}
	m.client.Transport = ts.Client().Transport
	return m
}

func TestWeMailSends(t *testing.T) {
	m := testWeMail(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/messages" {
			t.Errorf("got %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer wm_test" || r.Header.Get("x-vercel-protection-bypass") != "pass" {
			t.Errorf("wrong auth headers: %v", r.Header)
		}
		var got struct {
			InboxID       string   `json:"inbox_id"`
			To            []string `json:"to"`
			Subject, Text string
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		if got.InboxID != "ibx_1" || len(got.To) != 1 || got.To[0] != "a@example.com" || got.Subject == "" || !strings.Contains(got.Text, testLink) {
			t.Errorf("wrong message: %+v", got)
		}
		w.WriteHeader(http.StatusCreated)
	})
	if err := m.Send(context.Background(), "a@example.com", loginSubject, loginText(testLink)); err != nil {
		t.Fatal(err)
	}
}

func TestWeMailFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		want string
	}{
		"login wall": {func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/login" {
				t.Error("followed the redirect")
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
		}, "302"},
		"limit": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"Daily limit reached"}`)
		}, "Daily limit reached"},
		"blocked link": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"error":"Refused to send a link to `+testLink+`: listed"}`)
		}, "422"},
	} {
		t.Run(name, func(t *testing.T) {
			err := testWeMail(t, tc.h).Send(context.Background(), "a@example.com", loginSubject, loginText(testLink))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "sekrit") {
				t.Fatalf("error leaks the sign-in token: %v", err)
			}
		})
	}
}

func TestWeMailConfig(t *testing.T) {
	for _, cfg := range []WeMailConfig{
		{URL: "http://wemail.example.com", APIKey: "k", InboxID: "i"},
		{URL: "https://wemail.example.com", InboxID: "i"},
		{URL: "https://wemail.example.com", APIKey: "k"},
	} {
		if _, err := NewWeMailMailer(cfg); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
}
