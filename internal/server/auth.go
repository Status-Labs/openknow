package server

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookie   = "ok_session"
	loginTokenTTL   = 15 * time.Minute
	sessionTTL      = 30 * 24 * time.Hour
	loginsPerHour   = 5
	apiTokenPrefix  = "okt_"
	maxTokenNameLen = 60
)

// --- rate limiting ---

// rateLimiter allows n events per window per key (fixed window, in memory).
type rateLimiter struct {
	mu     sync.Mutex
	n      int
	window time.Duration
	hits   map[string]*windowCount
}

type windowCount struct {
	start time.Time
	count int
}

func newRateLimiter(n int, window time.Duration) *rateLimiter {
	return &rateLimiter{n: n, window: window, hits: map[string]*windowCount{}}
}

func (l *rateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hits) > 10000 { // bound memory: drop expired windows
		for k, w := range l.hits {
			if now.Sub(w.start) > l.window {
				delete(l.hits, k)
			}
		}
	}
	w := l.hits[key]
	if w == nil || now.Sub(w.start) > l.window {
		l.hits[key] = &windowCount{start: now, count: 1}
		return true
	}
	if w.count >= l.n {
		return false
	}
	w.count++
	return true
}

// --- API auth ---

type apiUser struct {
	Email string
	Role  string
	Kind  string
}

func (s *Server) withAPIUser(h func(http.ResponseWriter, *http.Request, *apiUser)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		token, ok := strings.CutPrefix(auth, "Bearer ")
		if !ok || !strings.HasPrefix(token, apiTokenPrefix) {
			writeJSONError(w, http.StatusUnauthorized, "missing or malformed API token (run `openknow login`)")
			return
		}
		email, role, kind, err := s.db.APITokenUser(r.Context(), hashToken(token))
		if errors.Is(err, errNotFound) {
			writeJSONError(w, http.StatusUnauthorized, "API token is invalid or revoked (run `openknow login`)")
			return
		}
		if err != nil {
			s.log.Error("api token lookup", "err", err)
			writeJSONError(w, http.StatusInternalServerError, "internal error")
			return
		}
		h(w, r, &apiUser{Email: email, Role: role, Kind: kind})
	}
}

// --- web sessions ---

// withSession loads the cookie session (nil if signed out) and enforces
// same-origin + CSRF checks on POSTs from signed-in users.
func (s *Server) withSession(h func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var sess *session
		if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
			sess, err = s.db.Session(r.Context(), hashToken(c.Value))
			if err != nil && !errors.Is(err, errNotFound) {
				s.log.Error("session lookup", "err", err)
				s.errorPage(w, r, nil, http.StatusInternalServerError, "Something went wrong", "Please try again in a moment.")
				return
			}
		}
		if r.Method == http.MethodPost {
			if !s.sameOrigin(r) {
				s.errorPage(w, r, sess, http.StatusForbidden, "Request blocked",
					"This form was submitted from another site. Go back and try again.")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			if err := r.ParseForm(); err != nil {
				s.errorPage(w, r, sess, http.StatusBadRequest, "Bad request", "The form couldn't be read.")
				return
			}
			if sess != nil && r.PostForm.Get("csrf") != sess.CSRF && r.URL.Path != "/login" && r.URL.Path != "/auth" {
				s.errorPage(w, r, sess, http.StatusForbidden, "Session expired",
					"Reload the page and try again.")
				return
			}
		}
		h(w, r, sess)
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.cfg.BaseURL.Scheme == "https",
		SameSite: http.SameSiteLaxMode,
	})
}

// validEmail normalizes and validates a bare email address.
func validEmail(s string) (string, bool) {
	s = normalizeEmail(s)
	if len(s) > 254 || strings.ContainsAny(s, "\r\n<>\" ,;") {
		return "", false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s || !strings.Contains(s[strings.LastIndex(s, "@")+1:], ".") {
		return "", false
	}
	return s, true
}

// --- handlers: sign in ---

func (s *Server) handleLoginForm(w http.ResponseWriter, r *http.Request, sess *session) {
	next := safeNext(r.URL.Query().Get("next"))
	if sess != nil {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "login", pageData{Title: "Sign in", Next: next})
}

func (s *Server) handleLoginSubmit(w http.ResponseWriter, r *http.Request, sess *session) {
	next := safeNext(r.PostForm.Get("next"))
	email, ok := validEmail(r.PostForm.Get("email"))
	if !ok {
		s.render(w, r, http.StatusUnprocessableEntity, "login", pageData{
			Title: "Sign in", Next: next, Email: r.PostForm.Get("email"),
			Error: "That doesn't look like an email address.",
		})
		return
	}
	if !s.ipLimit.allow("login:"+s.clientIP(r), s.now()) {
		s.render(w, r, http.StatusTooManyRequests, "login", pageData{
			Title: "Sign in", Next: next, Email: email,
			Error: "Too many attempts. Wait a minute and try again.",
		})
		return
	}
	// Always show the same confirmation so the form can't be used to discover
	// which emails have access.
	sent := pageData{Title: "Check your email", Email: email}
	ctx := r.Context()
	allowed, err := s.db.CanSignIn(ctx, email)
	if err != nil {
		s.log.Error("login lookup", "err", err)
		s.errorPage(w, r, sess, http.StatusInternalServerError, "Something went wrong", "Please try again in a moment.")
		return
	}
	if allowed {
		recent, err := s.db.RecentLoginTokens(ctx, email, time.Hour)
		if err != nil {
			s.log.Error("login rate lookup", "err", err)
		} else if recent < loginsPerHour {
			token := randomToken(32)
			if err := s.db.CreateLoginToken(ctx, hashToken(token), email, loginTokenTTL); err != nil {
				s.log.Error("create login token", "err", err)
			} else {
				q := url.Values{"token": {token}}
				if next != "/" {
					q.Set("next", next)
				}
				if err := s.mailer.Send(ctx, email, loginSubject, loginText(s.url("/auth")+"?"+q.Encode())); err != nil {
					s.log.Error("send login email", "err", err)
					s.render(w, r, http.StatusBadGateway, "login", pageData{
						Title: "Sign in", Next: next, Email: email,
						Error: "We couldn't send the email just now. Please try again in a few minutes.",
					})
					return
				}
			}
		}
	}
	s.render(w, r, http.StatusOK, "sent", sent)
}

// handleAuthConfirm shows a "Continue" button instead of signing in on GET, so
// email link scanners that prefetch URLs can't burn the single-use token.
func (s *Server) handleAuthConfirm(w http.ResponseWriter, r *http.Request, sess *session) {
	token := r.URL.Query().Get("token")
	next := safeNext(r.URL.Query().Get("next"))
	email, err := s.db.PeekLoginToken(r.Context(), hashToken(token))
	if err != nil {
		if !errors.Is(err, errNotFound) {
			s.log.Error("peek login token", "err", err)
		}
		s.render(w, r, http.StatusGone, "expired", pageData{Title: "Link expired", Next: next})
		return
	}
	s.render(w, r, http.StatusOK, "confirm", pageData{Title: "Sign in", Email: email, Token: token, Next: next})
}

func (s *Server) handleAuthSubmit(w http.ResponseWriter, r *http.Request, sess *session) {
	next := safeNext(r.PostForm.Get("next"))
	ctx := r.Context()
	email, err := s.db.ConsumeLoginToken(ctx, hashToken(r.PostForm.Get("token")))
	if err != nil {
		if !errors.Is(err, errNotFound) {
			s.log.Error("consume login token", "err", err)
		}
		s.render(w, r, http.StatusGone, "expired", pageData{Title: "Link expired", Next: next})
		return
	}
	if err := s.db.EnsureGuest(ctx, email); err != nil {
		s.log.Error("ensure user", "err", err)
		s.errorPage(w, r, nil, http.StatusInternalServerError, "Something went wrong", "Please try again.")
		return
	}
	value := randomToken(32)
	if err := s.db.CreateSession(ctx, hashToken(value), email, randomToken(32), sessionTTL); err != nil {
		s.log.Error("create session", "err", err)
		s.errorPage(w, r, nil, http.StatusInternalServerError, "Something went wrong", "Please try again.")
		return
	}
	s.setSessionCookie(w, value, int(sessionTTL.Seconds()))
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, sess *session) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if err := s.db.DeleteSession(r.Context(), hashToken(c.Value)); err != nil {
			s.log.Error("delete session", "err", err)
		}
	}
	s.setSessionCookie(w, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- handlers: API tokens ---

func canUpload(role string) bool { return isTeam(role) }

func (s *Server) requireSession(w http.ResponseWriter, r *http.Request, sess *session) bool {
	if sess == nil {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return false
	}
	return true
}

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.requireSession(w, r, sess) {
		return
	}
	s.renderTokens(w, r, sess, http.StatusOK, "", "")
}

func (s *Server) renderTokens(w http.ResponseWriter, r *http.Request, sess *session, status int, newToken, errMsg string) {
	var tokens []apiToken
	if canUpload(sess.Role) {
		var err error
		if tokens, err = s.db.ListAPITokens(r.Context(), sess.Email); err != nil {
			s.log.Error("list tokens", "err", err)
		}
	}
	s.render(w, r, status, "tokens", pageData{
		Title: "API tokens", Session: sess, Tokens: tokens, NewToken: newToken, Error: errMsg,
		CanUpload: canUpload(sess.Role), ServerURL: s.cfg.BaseURL.String(),
	})
}

func (s *Server) handleTokenCreate(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.requireSession(w, r, sess) {
		return
	}
	if !canUpload(sess.Role) {
		s.renderTokens(w, r, sess, http.StatusForbidden, "", "Sharing is for members. Ask an admin to make you a member.")
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if name == "" {
		name = "CLI"
	}
	if r := []rune(name); len(r) > maxTokenNameLen {
		name = string(r[:maxTokenNameLen])
	}
	token := apiTokenPrefix + randomToken(32)
	if err := s.db.CreateAPIToken(r.Context(), hashToken(token), randomToken(9), sess.Email, name); err != nil {
		s.log.Error("create api token", "err", err)
		s.renderTokens(w, r, sess, http.StatusInternalServerError, "", "Couldn't create a token. Please try again.")
		return
	}
	s.renderTokens(w, r, sess, http.StatusOK, token, "")
}

func (s *Server) handleTokenRevoke(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.requireSession(w, r, sess) {
		return
	}
	if err := s.db.RevokeAPIToken(r.Context(), sess.Email, r.PathValue("id")); err != nil {
		s.log.Error("revoke api token", "err", err)
	}
	http.Redirect(w, r, "/settings/tokens", http.StatusSeeOther)
}

// NewAPIToken creates an API token for email (used by the admin CLI for bots)
// and returns it. Only its hash is stored.
func NewAPIToken(ctx context.Context, db *DB, email, name string) (string, error) {
	token := apiTokenPrefix + randomToken(32)
	return token, db.CreateAPIToken(ctx, hashToken(token), randomToken(9), email, name)
}
