// Package server is openknow-server: the REST API for the CLI and the
// server-rendered pages for browsers. It is the only component that holds
// Postgres and object-storage credentials.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"time"

	"github.com/Status-Labs/openknow/internal/render"
)

// Config holds runtime settings, mostly from the environment.
type Config struct {
	BaseURL    *url.URL // public URL, e.g. https://openknow.example.com
	TrustProxy bool     // use X-Forwarded-For for client IPs (behind Caddy)
}

// Dev reports whether the server runs on localhost over plain HTTP.
func (c Config) Dev() bool {
	h := c.BaseURL.Hostname()
	return c.BaseURL.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1")
}

// Server wires everything together.
type Server struct {
	cfg     Config
	db      *DB
	objects Objects
	mailer  Mailer
	// inviteLimit is per owner.
	inviteLimit *rateLimiter
	log         *slog.Logger
	cache       *traceCache
	ipLimit     *rateLimiter
	pages       *pages
	now         func() time.Time
}

// New returns a server.
func New(cfg Config, db *DB, objects Objects, mailer Mailer, log *slog.Logger) *Server {
	return &Server{
		cfg: cfg, db: db, objects: objects, mailer: mailer, log: log,
		inviteLimit: newRateLimiter(invitesPerHour, time.Hour),
		cache:       newTraceCache(64),
		ipLimit:     newRateLimiter(10, time.Minute),
		pages:       newPages(),
		now:         time.Now,
	}
}

// Handler returns the HTTP handler with all routes and middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) }) //nolint:errcheck
	mux.HandleFunc("GET /readyz", s.handleReady)

	mux.HandleFunc("GET /assets/fonts/{file}", s.handleFont)

	// API (bearer token).
	mux.HandleFunc("GET /api/me", s.withAPIUser(s.handleMe))
	mux.HandleFunc("POST /api/traces", s.withAPIUser(s.handleUpload))
	mux.HandleFunc("GET /api/traces", s.withAPIUser(s.handleMyTraces))
	mux.HandleFunc("POST /api/traces/{id}/grants", s.withAPIUser(s.handleGrants))
	mux.HandleFunc("POST /api/traces/{id}/unshare", s.withAPIUser(s.handleUnshare))
	mux.HandleFunc("POST /api/search", s.withAPIUser(s.handleSearch))
	mux.HandleFunc("POST /api/traces/{id}/read", s.withAPIUser(s.handleRead))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONError(w, http.StatusNotFound, "not found")
	})

	// Web (cookie session).
	mux.HandleFunc("GET /{$}", s.withSession(s.handleHome))
	mux.HandleFunc("GET /dashboard", s.withSession(s.handleDashboard))
	mux.HandleFunc("GET /docs", s.withSession(s.handleDocs))
	mux.HandleFunc("GET /login", s.withSession(s.handleLoginForm))
	mux.HandleFunc("POST /login", s.withSession(s.handleLoginSubmit))
	mux.HandleFunc("GET /auth", s.withSession(s.handleAuthConfirm))
	mux.HandleFunc("POST /auth", s.withSession(s.handleAuthSubmit))
	mux.HandleFunc("POST /logout", s.withSession(s.handleLogout))
	mux.HandleFunc("GET /t/{id}", s.withSession(s.handleTrace))
	mux.HandleFunc("POST /t/{id}/access", s.withSession(s.handleAccess))
	mux.HandleFunc("POST /t/{id}/accept", s.withSession(s.handleAccept))
	mux.HandleFunc("GET /settings/tokens", s.withSession(s.handleTokens))
	mux.HandleFunc("POST /settings/tokens", s.withSession(s.handleTokenCreate))
	mux.HandleFunc("POST /settings/tokens/{id}/revoke", s.withSession(s.handleTokenRevoke))
	mux.HandleFunc("/", s.withSession(func(w http.ResponseWriter, r *http.Request, sess *session) {
		s.notFound(w, r, sess)
	}))

	return s.recoverer(s.logRequests(s.securityHeaders(mux)))
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.db.Ping(ctx); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := s.objects.Ping(ctx); err != nil {
		http.Error(w, "object storage unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Write([]byte("ready\n")) //nolint:errcheck
}

// handleFont serves the embedded web fonts, the only public static files.
func (s *Server) handleFont(w http.ResponseWriter, r *http.Request) {
	data, err := render.Fonts.ReadFile("fonts/" + r.PathValue("file"))
	if err != nil {
		s.notFound(w, r, nil)
		return
	}
	w.Header().Set("Content-Type", "font/woff2")
	// File names carry the font's version, so they never change.
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(data) //nolint:errcheck
}

// RunCleanup deletes expired tokens and sessions periodically until ctx ends.
func (s *Server) RunCleanup(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := s.db.Cleanup(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("cleanup failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// --- middleware ---

type ctxKey int

const nonceKey ctxKey = 1

func nonceFrom(r *http.Request) string {
	n, _ := r.Context().Value(nonceKey).(string)
	return n
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := randomToken(16)
		h := w.Header()
		h.Set("Content-Security-Policy", fmt.Sprintf(
			"default-src 'none'; img-src 'self' data:; font-src 'self'; style-src 'nonce-%s'; script-src 'nonce-%s'; "+
				"form-action 'self'; base-uri 'none'; frame-ancestors 'none'", nonce, nonce))
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "private, no-store")
		if s.cfg.BaseURL.Scheme == "https" {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), nonceKey, nonce)))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += n
	return n, err
}

// logRequests logs method, path (never the query string, which can hold
// tokens), status and duration. Bodies and headers are never logged.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		path := r.URL.Path
		if strings.HasPrefix(path, "/healthz") || strings.HasPrefix(path, "/readyz") {
			return
		}
		s.log.Info("request", "method", r.Method, "path", path, "status", sw.status,
			"bytes", sw.bytes, "ms", time.Since(start).Milliseconds())
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("panic", "err", v, "path", r.URL.Path, "stack", string(debug.Stack()))
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// clientIP returns the caller's IP for rate limiting.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// sameOrigin rejects cross-site form posts (defense in depth next to CSRF
// tokens). Browsers send Origin on POST; Sec-Fetch-Site covers the rest.
func (s *Server) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return r.Header.Get("Sec-Fetch-Site") != ""
	}
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == s.cfg.BaseURL.Scheme && u.Host == s.cfg.BaseURL.Host
}

// --- helpers ---

// randomToken returns n random bytes, base64url-encoded.
func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// safeNext returns next if it is a local path, else "/".
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") ||
		strings.ContainsAny(next, "\\\r\n") {
		return "/"
	}
	if u, err := url.Parse(next); err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return next
}

func (s *Server) url(path string) string {
	u := *s.cfg.BaseURL
	u.Path = strings.TrimRight(u.Path, "/") + path
	return u.String()
}

var errBadRequest = errors.New("bad request")
