package server

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Status-Labs/openknow/internal/render"
	"github.com/Status-Labs/openknow/internal/trace"
)

//go:embed pages.html.tmpl
var pagesTmpl string

//go:embed docs.html.tmpl
var docsTmpl string

//go:embed pages.css
var pagesCSS string

// pageData is the view model for every server page.
type pageData struct {
	Title     string
	Nonce     string
	CSS       template.CSS
	Wide      bool
	Session   *session
	Next      string
	Email     string
	Token     string
	Error     string
	Status    int
	Heading   string
	Message   string
	Traces    []traceRow
	Tokens    []apiToken
	NewToken  string
	CanUpload bool
	Team      bool // member or admin: sees the whole team's traces
	ServerURL string
	Filter    traceFilter // home
	Dashboard *dashboardView
	Invite    *pendingInvite  // invitation page
	Pending   []pendingInvite // home
}

type pages struct {
	byName map[string]*template.Template
}

func newPages() *pages {
	funcs := template.FuncMap{
		"iso":      func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"date":     func(t time.Time) string { return t.UTC().Format("Jan 2, 2006 15:04 UTC") },
		"day":      func(t time.Time) string { return t.UTC().Format("Jan 2, 2006") },
		"commas":   commas,
		"noteType": func(k string) string { return trace.NoteTypes[k] },
		"homeURL": func(f traceFilter, kind string) string {
			q := url.Values{}
			for k, v := range map[string]string{"q": f.Query, "owner": f.Owner, "kind": kind} {
				if v != "" {
					q.Set(k, v)
				}
			}
			return "/?" + q.Encode()
		},
		"plural":      plural,
		"themeJS":     render.ThemeJS,
		"themePicker": render.ThemePicker,
	}
	base := template.Must(template.New("pages").Funcs(funcs).Parse(pagesTmpl + docsTmpl + dashboardTmpl))
	p := &pages{byName: map[string]*template.Template{}}
	for _, name := range []string{"login", "sent", "confirm", "expired", "home", "dashboard", "tokens", "docs", "invite", "error"} {
		t := template.Must(base.Clone())
		template.Must(t.New("body").Parse(`{{template "` + name + `-body" .}}`))
		p.byName[name] = t
	}
	return p
}

var css = render.ServerCSS() + template.CSS(pagesCSS+dashboardCSS)

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, d pageData) {
	d.Nonce = nonceFrom(r)
	d.CSS = css
	if d.Next == "" {
		d.Next = "/"
	}
	var buf bytes.Buffer
	if err := s.pages.byName[name].ExecuteTemplate(&buf, "layout", d); err != nil {
		s.log.Error("render page", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes()) //nolint:errcheck
}

func (s *Server) errorPage(w http.ResponseWriter, r *http.Request, sess *session, status int, heading, msg string) {
	s.render(w, r, status, "error", pageData{
		Title: heading, Session: sess, Status: status, Heading: heading, Message: msg,
	})
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request, sess *session) {
	s.errorPage(w, r, sess, http.StatusNotFound, "Nothing to see here",
		"This page doesn't exist, or it hasn't been shared with you.")
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request, sess *session) {
	if sess == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	q := r.URL.Query()
	f := traceFilter{Owner: normalizeEmail(q.Get("owner")), Query: trace.CleanText(strings.TrimSpace(q.Get("q")))}
	if k := q.Get("kind"); k == "sessions" || k == "notes" {
		f.Kind = k
	}
	if len(f.Query) > 200 {
		f.Query = strings.ToValidUTF8(f.Query[:200], "")
	}
	traces, err := s.db.VisibleTraces(r.Context(), sess.Email, f, 100)
	if err != nil {
		s.log.Error("list traces", "err", err)
		s.errorPage(w, r, sess, http.StatusInternalServerError, "Something went wrong", "Please try again in a moment.")
		return
	}
	pending, err := s.db.PendingInvites(r.Context(), sess.Email)
	if err != nil {
		s.log.Error("list invites", "err", err)
	}
	s.render(w, r, http.StatusOK, "home", pageData{
		Pending: pending,
		Title:   "Traces", Wide: true, Session: sess, Traces: traces, Filter: f,
		CanUpload: canUpload(sess.Role), Team: isTeam(sess.Role), ServerURL: s.cfg.BaseURL.String(),
	})
}

// handleDocs shows the user guide. It is public, so it must not depend on
// anything private.
func (s *Server) handleDocs(w http.ResponseWriter, r *http.Request, sess *session) {
	s.render(w, r, http.StatusOK, "docs", pageData{
		Title: "Docs", Wide: true, Session: sess, ServerURL: s.cfg.BaseURL.String(),
	})
}

// handleTrace shows a trace to its owner or a granted reader. Everyone else,
// including for revoked or unknown traces, gets the same 404.
func (s *Server) handleTrace(w http.ResponseWriter, r *http.Request, sess *session) {
	id := r.PathValue("id")
	if sess == nil {
		http.Redirect(w, r, "/login?next="+template.URLQueryEscaper("/t/"+id), http.StatusSeeOther)
		return
	}
	ctx := r.Context()
	row, err := s.db.ViewableTrace(ctx, id, sess.Email)
	if errors.Is(err, errNotFound) {
		if invite, err := s.db.InviteFor(ctx, id, sess.Email); err == nil {
			s.render(w, r, http.StatusOK, "invite", pageData{Title: "Invitation", Session: sess, Invite: invite})
			return
		} else if !errors.Is(err, errNotFound) {
			s.log.Error("load invite", "err", err)
		}
		s.notFound(w, r, sess)
		return
	}
	if err != nil {
		s.log.Error("load trace", "err", err)
		s.errorPage(w, r, sess, http.StatusInternalServerError, "Something went wrong", "Please try again in a moment.")
		return
	}
	rev := row.CurrentRev
	if q := r.URL.Query().Get("rev"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n < 1 || n > row.CurrentRev {
			s.notFound(w, r, sess)
			return
		}
		rev = n
	}

	t, err := s.loadRevision(r, id, rev)
	if err != nil {
		s.log.Error("load revision", "err", err, "rev", rev)
		s.errorPage(w, r, sess, http.StatusBadGateway, "Couldn't load this trace", "Storage didn't respond. Please try again.")
		return
	}
	revs, err := s.db.Revisions(ctx, id)
	if err != nil {
		s.log.Error("list revisions", "err", err)
	}
	picker := make([]render.Revision, 0, len(revs))
	for _, v := range revs {
		picker = append(picker, render.Revision{Rev: v.Rev, Messages: v.Messages, At: v.CreatedAt})
	}
	access := render.Access{Team: row.Team}
	if row.OwnerEmail == sess.Email {
		access.Owner = true
		access.Readers, err = s.db.Readers(ctx, id)
		if err == nil {
			access.Invites, err = s.db.Invites(ctx, id)
		}
		if err != nil {
			s.log.Error("list readers", "err", err)
			s.errorPage(w, r, sess, http.StatusInternalServerError, "Something went wrong", "Please try again in a moment.")
			return
		}
	}
	page, err := render.HTML(render.Page{Trace: t, Nonce: nonceFrom(r), Viewer: sess.Email, CSRF: sess.CSRF, Team: sess.Team(),
		Revisions: picker, Access: &access, Now: s.now()})
	if err != nil {
		s.log.Error("render trace", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(page) //nolint:errcheck
}

// handleAccess changes who can read the signed-in owner's trace: invite, approve or
// remove one email address, or turn team access on or off.
func (s *Server) handleAccess(w http.ResponseWriter, r *http.Request, sess *session) {
	id := r.PathValue("id")
	if sess == nil {
		http.Redirect(w, r, "/login?next="+template.URLQueryEscaper("/t/"+id), http.StatusSeeOther)
		return
	}
	var c accessChange
	if v := r.PostForm.Get("add"); v != "" {
		email, ok := validEmail(v)
		if !ok {
			s.errorPage(w, r, sess, http.StatusBadRequest, "That's not an email address", "Nobody was added. Go back and check the address.")
			return
		}
		c.Add = []string{email}
	}
	if v := r.PostForm.Get("approve"); v != "" {
		c.Approve = []string{normalizeEmail(v)}
	}
	if v := r.PostForm.Get("remove"); v != "" {
		c.Remove = []string{normalizeEmail(v)}
	}
	if v := r.PostForm.Get("team"); v == "on" || v == "off" {
		on := v == "on"
		c.Team = &on
	}
	access, err := s.db.UpdateAccess(r.Context(), id, sess.Email, c)
	switch {
	case errors.Is(err, errNotFound), errors.Is(err, errRevoked):
		s.notFound(w, r, sess)
	case errors.Is(err, errNotAccepted):
		s.errorPage(w, r, sess, http.StatusConflict, "Nobody to approve", "That invitation was removed or hasn't been accepted yet. Open the session again to see who's waiting.")
	case err != nil:
		s.log.Error("change access", "err", err)
		s.errorPage(w, r, sess, http.StatusInternalServerError, "Something went wrong", "Who can read this session may not have changed. Open it again to check.")
	default:
		s.notifyAccess(r.Context(), id, sess.Email, &access)
		http.Redirect(w, r, "/t/"+id, http.StatusSeeOther)
	}
}

func (s *Server) loadRevision(r *http.Request, id string, rev int) (*trace.Trace, error) {
	key, err := s.db.RevisionKey(r.Context(), id, rev)
	if err != nil {
		return nil, err
	}
	if t := s.cache.get(key); t != nil {
		return t, nil
	}
	data, err := s.objects.Get(r.Context(), key)
	if err != nil {
		return nil, err
	}
	var t trace.Trace
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, err
	}
	s.cache.put(key, &t)
	return &t, nil
}

// traceCache keeps recently viewed revisions in memory by object key. Objects
// never change (cleaning a revision gives it a new one), so entries never go
// stale; access is still checked per request.
type traceCache struct {
	mu    sync.Mutex
	max   int
	order []string
	items map[string]*trace.Trace
}

func newTraceCache(max int) *traceCache {
	return &traceCache{max: max, items: map[string]*trace.Trace{}}
}

func (c *traceCache) get(key string) *trace.Trace {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.items[key]
}

func (c *traceCache) put(k string, t *trace.Trace) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.items[k]; ok {
		return
	}
	if len(c.order) >= c.max {
		delete(c.items, c.order[0])
		c.order = c.order[1:]
	}
	c.order = append(c.order, k)
	c.items[k] = t
}
