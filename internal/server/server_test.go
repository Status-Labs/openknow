package server

import (
	"context"
	"errors"
	"github.com/Status-Labs/openknow/internal/redact"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Status-Labs/openknow/internal/api"
	"github.com/Status-Labs/openknow/internal/trace"
)

// Integration tests need Postgres. With docker compose running:
//
//	OPENKNOW_TEST_DATABASE_URL=postgres://openknow:openknow-dev-only@127.0.0.1:5433/openknow_test?sslmode=disable go test ./internal/server/
//
// The test database is wiped on every run.

type captureMailer struct {
	mu    sync.Mutex
	links map[string]string // sign-in links
	other map[string]string // the last other email, subject first
	fail  bool
}

var linkRe = regexp.MustCompile(`https?://\S+`)

func (m *captureMailer) Send(_ context.Context, to, subject, text string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.fail:
		return errors.New("mail is down")
	case subject == loginSubject:
		m.links[to] = linkRe.FindString(text)
	default:
		m.other[to] = subject + "\n" + text
	}
	return nil
}

func (m *captureMailer) takeOther(to string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.other[to]
	delete(m.other, to)
	return t
}

func (m *captureMailer) take(to string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.links[to]
	delete(m.links, to)
	return l
}

type env struct {
	t       *testing.T
	ts      *httptest.Server
	db      *DB
	objects *MemObjects
	mail    *captureMailer
}

func setup(t *testing.T) *env {
	t.Helper()
	dsn := os.Getenv("OPENKNOW_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set OPENKNOW_TEST_DATABASE_URL to run server integration tests")
	}
	ctx := context.Background()
	db, err := OpenDB(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	ts.Start()
	base, _ := url.Parse(ts.URL)
	e := &env{t: t, ts: ts, db: db, objects: NewMemObjects(), mail: &captureMailer{links: map[string]string{}, other: map[string]string{}}}
	s := New(Config{BaseURL: base}, db, e.objects, e.mail, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ts.Config.Handler = s.Handler()
	t.Cleanup(func() { ts.Close(); db.Close() })
	return e
}

// member creates a member with an API token and returns a client.
func (e *env) member(email string) *api.Client {
	e.t.Helper()
	ctx := context.Background()
	if err := e.db.SetUserRole(ctx, email, RoleMember); err != nil {
		e.t.Fatal(err)
	}
	return e.tokenClient(email)
}

func (e *env) roleClient(email, role string) *api.Client {
	e.t.Helper()
	if err := e.db.SetUserRole(context.Background(), email, role); err != nil {
		e.t.Fatal(err)
	}
	return e.tokenClient(email)
}

func (e *env) tokenClient(email string) *api.Client {
	e.t.Helper()
	token := apiTokenPrefix + randomToken(32)
	if err := e.db.CreateAPIToken(context.Background(), hashToken(token), randomToken(9), email, "test"); err != nil {
		e.t.Fatal(err)
	}
	return api.NewClient(e.ts.URL, token)
}

// letIn makes emails readers of a trace they were invited to, without the steps in between.
func (e *env) letIn(id string, emails ...string) {
	e.t.Helper()
	ctx := context.Background()
	for _, email := range emails {
		owner, err := e.db.AcceptInvite(ctx, id, email)
		if err != nil {
			e.t.Fatal(email, err)
		}
		if _, err := e.db.UpdateAccess(ctx, id, owner, accessChange{Approve: []string{email}}); err != nil {
			e.t.Fatal(email, err)
		}
	}
}

// browser is a cookie-carrying client that doesn't follow redirects and sends
// a same-origin Origin header on POSTs.
type browser struct {
	e *env
	c *http.Client
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{e: e, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
}

func (b *browser) get(path string) (int, string, http.Header) {
	b.e.t.Helper()
	resp, err := b.c.Get(b.e.ts.URL + path)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

func (b *browser) post(path string, form url.Values, origin string) (int, string, http.Header) {
	b.e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, b.e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin == "" {
		origin = b.e.ts.URL
	}
	req.Header.Set("Origin", origin)
	resp, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

// signIn runs the full magic-link flow for email.
func (b *browser) signIn(email, next string) {
	b.e.t.Helper()
	if code, body, _ := b.post("/login", url.Values{"email": {email}, "next": {next}}, ""); code != 200 || !strings.Contains(body, "Check your email") {
		b.e.t.Fatalf("login: %d\n%s", code, body)
	}
	link := b.e.mail.take(email)
	if link == "" {
		b.e.t.Fatalf("no sign-in link sent to %s", email)
	}
	u, _ := url.Parse(link)
	code, body, _ := b.get(u.RequestURI())
	if code != 200 || !strings.Contains(body, "Continue as "+email) {
		b.e.t.Fatalf("confirm page: %d\n%s", code, body)
	}
	q := u.Query()
	code, _, h := b.post("/auth", url.Values{"token": {q.Get("token")}, "next": {q.Get("next")}}, "")
	if code != http.StatusSeeOther {
		b.e.t.Fatalf("auth: %d", code)
	}
	if want := next; want != "" && h.Get("Location") != want {
		b.e.t.Fatalf("redirected to %q, want %q", h.Get("Location"), want)
	}
}

func sampleTrace(session string, texts ...string) *trace.Trace {
	t := &trace.Trace{
		SchemaVersion: trace.SchemaVersion, Agent: "opencode", SessionID: session,
		Title: "Demo " + session, Cwd: "/repo", Model: "prov/m",
		CreatedAt: time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC),
	}
	for _, s := range texts {
		t.Messages = append(t.Messages, trace.Message{Role: trace.RoleUser, Text: s})
	}
	return t
}

func TestShareAndViewFlow(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.member("owner@example.com")

	// First share creates rev 1 and grants a friend.
	res, err := owner.Upload(ctx, &api.UploadRequest{
		Trace: sampleTrace("ses_1", "hello", "how do I deploy?"), Grants: []string{"Friend@Example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Created || res.Rev != 1 || res.Unchanged || len(res.Grants) != 0 || len(res.Invites) != 1 || res.Invites[0].Email != "friend@example.com" {
		t.Fatalf("first upload: %+v", res)
	}
	if !strings.HasSuffix(res.URL, "/t/"+res.ID) || e.objects.Len() != 1 {
		t.Fatalf("url %q, objects %d", res.URL, e.objects.Len())
	}

	// Same content: no new revision, but new people are still invited.
	e.letIn(res.ID, "friend@example.com")
	again, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_1", "hello", "how do I deploy?"), Grants: []string{"second@example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if again.Created || !again.Unchanged || again.Rev != 1 || again.ID != res.ID || len(again.Grants) != 1 || len(again.Invites) != 1 || e.objects.Len() != 1 {
		t.Fatalf("unchanged upload: %+v (objects %d)", again, e.objects.Len())
	}

	// More chatting: rev 2 at the same id.
	more, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_1", "hello", "how do I deploy?", "thanks!")})
	if err != nil {
		t.Fatal(err)
	}
	if more.Rev != 2 || more.ID != res.ID || more.Unchanged || e.objects.Len() != 2 {
		t.Fatalf("second revision: %+v", more)
	}

	path := "/t/" + res.ID

	// Signed out: redirected to login with next.
	anon := e.browser()
	if code, _, h := anon.get(path); code != http.StatusSeeOther || !strings.Contains(h.Get("Location"), "/login?next=") {
		t.Fatalf("anonymous view: %d %v", code, h.Get("Location"))
	}

	// Friend signs in via magic link and lands on the trace.
	friend := e.browser()
	friend.signIn("friend@example.com", path)
	code, body, h := friend.get(path)
	if code != 200 || !strings.Contains(body, "Demo ses_1") || !strings.Contains(body, "thanks!") {
		t.Fatalf("friend view: %d\n%s", code, body)
	}
	if !strings.Contains(h.Get("Content-Security-Policy"), "nonce-") || h.Get("Cache-Control") != "private, no-store" {
		t.Errorf("security headers: %v", h)
	}
	if code, body, _ := friend.get(path + "?rev=1"); code != 200 || strings.Contains(body, "thanks!") {
		t.Errorf("rev 1 should be the old content: %d", code)
	}
	if code, _, _ := friend.get(path + "?rev=3"); code != 404 {
		t.Errorf("nonexistent rev: %d", code)
	}
	if code, body, _ := friend.get("/"); code != 200 || !strings.Contains(body, "owner@example.com") {
		t.Errorf("home list: %d", code)
	}

	// A stranger who signs up as a guest can't see it, and gets 404, not 403.
	if err := e.db.EnsureGuest(ctx, "stranger@example.com"); err != nil {
		t.Fatal(err)
	}
	stranger := e.browser()
	stranger.signIn("stranger@example.com", "")
	if code, body, _ := stranger.get(path); code != 404 || strings.Contains(body, "Demo ses_1") {
		t.Fatalf("stranger view: %d", code)
	}

	// The owner can view their own trace without a grant.
	ob := e.browser()
	ob.signIn("owner@example.com", path)
	if code, _, _ := ob.get(path); code != 200 {
		t.Fatalf("owner view: %d", code)
	}
}

func TestFonts(t *testing.T) {
	b := setup(t).browser()
	code, body, h := b.get("/assets/fonts/geist-5.3.1.woff2")
	if code != 200 || !strings.HasPrefix(body, "wOF2") || h.Get("Content-Type") != "font/woff2" {
		t.Errorf("font: %d %q", code, h.Get("Content-Type"))
	}
	if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "font-src 'self';") || strings.Contains(csp, "unsafe") {
		t.Errorf("csp: %s", csp)
	}
	for _, path := range []string{"/assets/fonts/", "/assets/fonts/nope.woff2", "/assets/fonts/..%2ftheme.css", "/assets/fonts/%2e%2e%2f%2e%2e%2frender.go", "/assets/", "/assets/theme.css"} {
		if code, _, h := b.get(path); code != 404 || h.Get("Cache-Control") != "private, no-store" {
			t.Errorf("%s: %d %q", path, code, h.Get("Cache-Control"))
		}
	}
}

func TestDocs(t *testing.T) {
	e := setup(t)
	b := e.browser()
	code, body, _ := b.get("/docs")
	if code != 200 || !strings.Contains(body, "Share your first session") || !strings.Contains(body, `href="/login"`) {
		t.Fatalf("signed out: %d", code)
	}
	if _, body, _ := b.get("/login"); !strings.Contains(body, `href="/docs"`) {
		t.Error("the sign-in page should link to the docs")
	}
	if err := e.db.EnsureGuest(context.Background(), "guest@example.com"); err != nil {
		t.Fatal(err)
	}
	b.signIn("guest@example.com", "")
	if code, body, _ := b.get("/docs"); code != 200 || !strings.Contains(body, "guest@example.com") {
		t.Errorf("signed in: %d", code)
	}
	if _, body, _ := b.get("/"); !strings.Contains(body, `href="/docs"`) {
		t.Error("the traces page should link to the docs")
	}
}

func TestLoginDoesNotRevealAccounts(t *testing.T) {
	e := setup(t)
	b := e.browser()
	code, body, _ := b.post("/login", url.Values{"email": {"nobody@example.com"}}, "")
	if code != 200 || !strings.Contains(body, "Check your email") {
		t.Fatalf("unknown email should look the same: %d", code)
	}
	if e.mail.take("nobody@example.com") != "" {
		t.Fatal("no link should be sent to unknown emails")
	}
	if code, _, _ := b.post("/login", url.Values{"email": {"not-an-email"}}, ""); code != http.StatusUnprocessableEntity {
		t.Errorf("invalid email: %d", code)
	}
}

func TestMagicLinkIsSingleUse(t *testing.T) {
	e := setup(t)
	if err := e.db.SetUserRole(context.Background(), "a@example.com", RoleGuest); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	b.post("/login", url.Values{"email": {"a@example.com"}}, "")
	u, _ := url.Parse(e.mail.take("a@example.com"))
	token := u.Query().Get("token")

	// Concurrent use: exactly one succeeds.
	var wg sync.WaitGroup
	codes := make(chan int, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _, _ := e.browser().post("/auth", url.Values{"token": {token}}, "")
			codes <- code
		}()
	}
	wg.Wait()
	close(codes)
	ok := 0
	for c := range codes {
		if c == http.StatusSeeOther {
			ok++
		} else if c != http.StatusGone {
			t.Errorf("unexpected status %d", c)
		}
	}
	if ok != 1 {
		t.Fatalf("token used %d times, want exactly 1", ok)
	}
	if code, body, _ := b.get(u.RequestURI()); code != http.StatusGone || !strings.Contains(body, "expired") {
		t.Errorf("used link should show expired: %d", code)
	}
}

func TestUploadRules(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.member("owner@example.com")

	// Server-side redaction backstop.
	leaky := sampleTrace("ses_leak", "key: sk-"+"proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
	_, err := owner.Upload(ctx, &api.UploadRequest{Trace: leaky})
	if !api.IsStatus(err, http.StatusUnprocessableEntity) || e.objects.Len() != 0 {
		t.Fatalf("unredacted upload: %v", err)
	}

	// Readers can't upload, even with a token.
	if err := e.db.EnsureGuest(ctx, "reader@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.tokenClient("reader@example.com").Upload(ctx, &api.UploadRequest{Trace: sampleTrace("s", "x")}); !api.IsStatus(err, http.StatusForbidden) {
		t.Fatalf("reader upload: %v", err)
	}

	// Bad tokens and bad input.
	if _, err := api.NewClient(e.ts.URL, "okt_nope").Me(ctx); !api.IsStatus(err, http.StatusUnauthorized) {
		t.Fatalf("bad token: %v", err)
	}
	bad := sampleTrace("s", "x")
	bad.SchemaVersion = 99
	if _, err := owner.Upload(ctx, &api.UploadRequest{Trace: bad}); !api.IsStatus(err, http.StatusBadRequest) {
		t.Fatalf("bad schema: %v", err)
	}
	if _, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("s", "x"), Grants: []string{"x\r\nBcc: evil@example.com"}}); !api.IsStatus(err, http.StatusBadRequest) {
		t.Fatalf("header-injection grant: %v", err)
	}

	// Two owners can share the same session id independently.
	other := e.member("other@example.com")
	a, _ := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_same", "a")})
	b, _ := other.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_same", "a")})
	if a == nil || b == nil || a.ID == b.ID {
		t.Fatalf("separate owners should get separate traces: %+v %+v", a, b)
	}
}

func TestConcurrentUploadsGetDistinctRevisions(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.member("owner@example.com")
	var wg sync.WaitGroup
	revs := make(chan int, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_c", strings.Repeat("x", i+1))})
			if err != nil {
				t.Error(err)
				return
			}
			revs <- res.Rev
		}(i)
	}
	wg.Wait()
	close(revs)
	seen := map[int]bool{}
	for r := range revs {
		if seen[r] {
			t.Errorf("duplicate revision %d", r)
		}
		seen[r] = true
	}
	if len(seen) != 6 || e.objects.Len() != 6 {
		t.Fatalf("want 6 distinct revisions, got %v (objects %d)", seen, e.objects.Len())
	}
}

func TestCrossSitePostsAreBlocked(t *testing.T) {
	e := setup(t)
	b := e.browser()
	if code, _, _ := b.post("/login", url.Values{"email": {"a@example.com"}}, "https://evil.example"); code != http.StatusForbidden {
		t.Fatalf("cross-site login post: %d", code)
	}
}

func TestTokensPage(t *testing.T) {
	e := setup(t)
	if err := e.db.SetUserRole(context.Background(), "up@example.com", RoleMember); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	b.signIn("up@example.com", "")
	_, body, _ := b.get("/settings/tokens")
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if csrf == nil {
		t.Fatal("no csrf token on page")
	}
	// Missing CSRF is rejected.
	if code, _, _ := b.post("/settings/tokens", url.Values{"name": {"laptop"}}, ""); code != http.StatusForbidden {
		t.Fatalf("post without csrf: %d", code)
	}
	code, body, _ := b.post("/settings/tokens", url.Values{"name": {"laptop"}, "csrf": {csrf[1]}}, "")
	tok := regexp.MustCompile(`okt_[A-Za-z0-9_-]+`).FindString(body)
	if code != 200 || tok == "" {
		t.Fatalf("create token: %d", code)
	}
	me, err := api.NewClient(e.ts.URL, tok).Me(context.Background())
	if err != nil || me.Email != "up@example.com" || me.Role != RoleMember {
		t.Fatalf("token should work: %+v %v", me, err)
	}
}

func TestTeamVisibility(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	alice := e.member("alice@example.com")
	res, err := alice.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_team", "team secret plan"), Team: true})
	if err != nil {
		t.Fatal(err)
	}
	path := "/t/" + res.ID

	// Another member and an admin see it without a grant.
	e.member("bob@example.com")
	if err := e.db.SetUserRole(ctx, "root@example.com", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"bob@example.com", "root@example.com"} {
		b := e.browser()
		b.signIn(who, "")
		if code, _, _ := b.get(path); code != 200 {
			t.Errorf("%s view: %d", who, code)
		}
		if _, body, _ := b.get("/"); !strings.Contains(body, "Demo ses_team") {
			t.Errorf("%s home doesn't list the team trace", who)
		}
	}

	// A guest doesn't, until granted.
	if err := e.db.EnsureGuest(ctx, "guest@example.com"); err != nil {
		t.Fatal(err)
	}
	g := e.browser()
	g.signIn("guest@example.com", "")
	if code, _, _ := g.get(path); code != 404 {
		t.Fatalf("guest view before grant: %d", code)
	}
	if _, err := alice.Grants(ctx, res.ID, &api.GrantsRequest{Add: []string{"guest@example.com"}}); err != nil {
		t.Fatal(err)
	}
	e.letIn(res.ID, "guest@example.com")
	if code, body, _ := g.get("/"); code != 200 || !strings.Contains(body, "Shared with you") {
		t.Errorf("guest home after grant: %d", code)
	}
	if code, _, _ := g.get(path); code != 200 {
		t.Fatalf("guest view after grant: %d", code)
	}

	// Demoting the owner to guest hides their traces from the team.
	if err := e.db.SetUserRole(ctx, "alice@example.com", RoleGuest); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	b.signIn("bob@example.com", "")
	if code, _, _ := b.get(path); code != 404 {
		t.Errorf("member view of a guest's trace: %d", code)
	}

	// Guests can't upload.
	if _, err := alice.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_x", "hi")}); !api.IsStatus(err, http.StatusForbidden) {
		t.Errorf("guest upload: %v", err)
	}
}

func TestBots(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.db.SetUser(ctx, "ci-bot@example.com", RoleMember, KindBot); err != nil {
		t.Fatal(err)
	}
	token, err := NewAPIToken(ctx, e.db, "ci-bot@example.com", "bot")
	if err != nil {
		t.Fatal(err)
	}
	bot := api.NewClient(e.ts.URL, token)
	me, err := bot.Me(ctx)
	if err != nil || me.Kind != KindBot || me.Role != RoleMember {
		t.Fatalf("me: %+v %v", me, err)
	}
	// A bot's trace goes to the team, unless it names someone.
	if list, err := bot.TraceList(ctx, "", ""); err != nil || !list.BotDefaultTeam {
		t.Errorf("the bot isn't told: %+v %v", list, err)
	}
	if res, err := bot.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_named", "x"), Grants: []string{"a@example.com"}}); err != nil || res.Team || len(res.Grants) != 1 {
		t.Errorf("bot trace for one person: %+v %v", res, err)
	}
	res, err := bot.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_bot", "nightly run")})
	if err != nil {
		t.Fatal(err)
	}

	// Bots never get sign-in links.
	e.browser().post("/login", url.Values{"email": {"ci-bot@example.com"}}, "")
	if e.mail.take("ci-bot@example.com") != "" {
		t.Error("a sign-in link was sent to a bot")
	}

	// Members see bot traces, with a badge.
	e.member("m@example.com")
	b := e.browser()
	b.signIn("m@example.com", "")
	if _, body, _ := b.get("/"); !strings.Contains(body, "chip-bot") {
		t.Error("home doesn't mark the bot trace")
	}
	if code, _, _ := b.get("/t/" + res.ID); code != 200 {
		t.Errorf("member view of bot trace: %d", code)
	}
}

func TestUnknownAgentRejected(t *testing.T) {
	e := setup(t)
	tr := sampleTrace("ses_a", "hi")
	tr.Agent = "mystery"
	if _, err := e.member("o@example.com").Upload(context.Background(), &api.UploadRequest{Trace: tr}); !api.IsStatus(err, http.StatusBadRequest) {
		t.Fatalf("unknown agent: %v", err)
	}
}

func TestGrantsAndUnshare(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.member("owner@example.com")
	other := e.member("other@example.com")
	res, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_g", "hi"), Grants: []string{"a@example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	e.letIn(res.ID, "a@example.com")

	// Lookup by session.
	list, err := owner.MyTraces(ctx, "opencode", "ses_g")
	if err != nil || len(list) != 1 || list[0].ID != res.ID || list[0].Rev != 1 || len(list[0].Grants) != 1 {
		t.Fatalf("my traces: %+v %v", list, err)
	}
	if l, _ := other.MyTraces(ctx, "", ""); len(l) != 0 {
		t.Errorf("other member sees %d of my traces in their own list", len(l))
	}

	grants, err := owner.Grants(ctx, res.ID, &api.GrantsRequest{Add: []string{"B@example.com"}, Remove: []string{"a@example.com"}})
	if err != nil || len(grants.Grants) != 0 || len(grants.Invites) != 1 || grants.Invites[0].Email != "b@example.com" {
		t.Fatalf("grants: %v %v", grants, err)
	}
	// Revoked reader loses access.
	a := e.browser()
	if err := e.db.EnsureGuest(ctx, "a@example.com"); err != nil {
		t.Fatal(err)
	}
	a.signIn("a@example.com", "")
	if code, _, _ := a.get("/t/" + res.ID); code != 404 {
		t.Errorf("revoked reader: %d", code)
	}

	// Only the owner manages grants or unshares; others get 404.
	if _, err := other.Grants(ctx, res.ID, &api.GrantsRequest{Add: []string{"x@example.com"}}); !api.IsStatus(err, http.StatusNotFound) {
		t.Errorf("non-owner grant: %v", err)
	}
	if err := other.Unshare(ctx, res.ID); !api.IsStatus(err, http.StatusNotFound) {
		t.Errorf("non-owner unshare: %v", err)
	}

	if err := owner.Unshare(ctx, res.ID); err != nil {
		t.Fatal(err)
	}
	ob := e.browser()
	ob.signIn("owner@example.com", "")
	if code, _, _ := ob.get("/t/" + res.ID); code != 404 {
		t.Errorf("unshared trace: %d", code)
	}
	if _, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_g", "hi", "more")}); !api.IsStatus(err, http.StatusConflict) {
		t.Errorf("re-upload after unshare: %v", err)
	}
	if _, err := owner.Grants(ctx, res.ID, &api.GrantsRequest{Add: []string{"x@example.com"}}); !api.IsStatus(err, http.StatusConflict) {
		t.Errorf("grant after unshare: %v", err)
	}
	if l, _ := owner.MyTraces(ctx, "opencode", "ses_g"); len(l) != 1 || !l[0].Unshared {
		t.Errorf("unshared listing: %+v", l)
	}
}

func TestRemoveReaderOnTracePage(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	res, err := e.member("owner@example.com").Upload(ctx, &api.UploadRequest{
		Trace: sampleTrace("ses_r", "hi"), Grants: []string{"typo@example.com", "friend@example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	e.letIn(res.ID, "typo@example.com", "friend@example.com")
	page, remove := "/t/"+res.ID, "/t/"+res.ID+"/access"
	open := func(email string) (*browser, string, string) {
		b := e.browser()
		b.signIn(email, "")
		code, body, _ := b.get(page)
		csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
		if code != 200 || csrf == nil {
			t.Fatalf("%s opens trace: %d", email, code)
		}
		return b, body, csrf[1]
	}

	// Other readers neither see the list nor can change it.
	typo, body, csrf := open("typo@example.com")
	if strings.Contains(body, "friend@example.com") || strings.Contains(body, remove) {
		t.Error("a reader sees who else can read")
	}
	if code, _, _ := typo.post(remove, url.Values{"remove": {"friend@example.com"}, "csrf": {csrf}}, ""); code != 404 {
		t.Errorf("reader removes a reader: %d", code)
	}

	owner, body, csrf := open("owner@example.com")
	if !strings.Contains(body, "typo@example.com") || !strings.Contains(body, "friend@example.com") {
		t.Error("owner doesn't see the readers")
	}
	if code, _, _ := owner.post(remove, url.Values{"remove": {"typo@example.com"}}, ""); code != http.StatusForbidden {
		t.Errorf("remove without csrf: %d", code)
	}
	code, _, h := owner.post(remove, url.Values{"remove": {"typo@example.com"}, "csrf": {csrf}}, "")
	if code != http.StatusSeeOther || h.Get("Location") != page {
		t.Fatalf("remove: %d %s", code, h.Get("Location"))
	}
	if _, body, _ := owner.get(page); strings.Contains(body, "typo@example.com") || !strings.Contains(body, "friend@example.com") {
		t.Error("wrong readers left after removal")
	}
	// Access ends at once, even for someone already signed in.
	if code, _, _ := typo.get(page); code != 404 {
		t.Errorf("removed reader: %d", code)
	}
}

// Adding a person takes three steps: invite, accept, approve.
func TestInviteAcceptApprove(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.member("owner@example.com")
	res, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_i", "secret plan")})
	if err != nil {
		t.Fatal(err)
	}
	page := "/t/" + res.ID
	csrfRe := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	ob := e.browser()
	ob.signIn("owner@example.com", "")
	_, body, _ := ob.get(page)
	csrf := csrfRe.FindStringSubmatch(body)[1]
	set := func(k, v string) int {
		t.Helper()
		code, _, _ := ob.post(page+"/access", url.Values{"csrf": {csrf}, k: {v}}, "")
		return code
	}

	// Invite.
	if code := set("add", "Friend@example.com"); code != http.StatusSeeOther {
		t.Fatalf("invite: %d", code)
	}
	mail := e.mail.takeOther("friend@example.com")
	if !strings.Contains(mail, "owner@example.com") || !strings.Contains(mail, page) || strings.Contains(mail, "Demo") {
		t.Errorf("invitation email: %q", mail)
	}
	if _, body, _ := ob.get(page); !strings.Contains(body, "Only you") || !strings.Contains(body, "Hasn&#39;t accepted yet") && !strings.Contains(body, "Hasn't accepted yet") || strings.Contains(body, `name="approve"`) {
		t.Error("owner's page after inviting is wrong")
	}
	if code := set("approve", "friend@example.com"); code != http.StatusConflict {
		t.Errorf("approved before accepting: %d", code)
	}

	// The invited person can sign in, but learns nothing about the session.
	fb := e.browser()
	fb.signIn("friend@example.com", page)
	blind := func(when string) string {
		t.Helper()
		for _, p := range []string{page, page + "?rev=1", "/", "/?q=secret"} {
			if _, body, _ := fb.get(p); strings.Contains(body, "secret plan") || strings.Contains(body, "Demo ses_i") {
				t.Errorf("%s: %s gives the session away", when, p)
			}
		}
		_, body, _ := fb.get(page)
		return body
	}
	body = blind("invited")
	if !strings.Contains(body, page+"/accept") {
		t.Fatal("no way to accept")
	}
	fcsrf := csrfRe.FindStringSubmatch(body)[1]
	if code, _, _ := fb.post(page+"/access", url.Values{"csrf": {fcsrf}, "approve": {"friend@example.com"}}, ""); code != 404 {
		t.Errorf("approved themselves: %d", code)
	}
	if code, _, _ := fb.post(page+"/accept", url.Values{}, ""); code != http.StatusForbidden {
		t.Errorf("accept without csrf: %d", code)
	}

	// Accept. The owner hears about it once.
	accept := func() {
		t.Helper()
		if code, _, h := fb.post(page+"/accept", url.Values{"csrf": {fcsrf}}, ""); code != http.StatusSeeOther || h.Get("Location") != page {
			t.Fatalf("accept: %d", code)
		}
	}
	accept()
	if mail := e.mail.takeOther("owner@example.com"); !strings.Contains(mail, "friend@example.com accepted") || !strings.Contains(mail, page) {
		t.Errorf("email to the owner: %q", mail)
	}
	accept()
	if e.mail.takeOther("owner@example.com") != "" {
		t.Error("accepting twice emails the owner twice")
	}
	if body := blind("accepted"); !strings.Contains(body, "Waiting for approval") {
		t.Error("the page doesn't say they're waiting")
	}
	if _, body, _ := ob.get("/"); !strings.Contains(body, "waiting for your approval") {
		t.Error("the owner's list doesn't mention it")
	}
	if _, body, _ := ob.get(page); !strings.Contains(body, `name="approve"`) {
		t.Error("the owner can't approve")
	}

	// Approve.
	if code := set("approve", "friend@example.com"); code != http.StatusSeeOther {
		t.Fatalf("approve: %d", code)
	}
	if code, body, _ := fb.get(page); code != 200 || !strings.Contains(body, "secret plan") {
		t.Errorf("approved reader: %d", code)
	}
	if mail := e.mail.takeOther("friend@example.com"); !strings.Contains(mail, "can now read") {
		t.Errorf("email after approval: %q", mail)
	}
	if set("approve", "friend@example.com") != http.StatusSeeOther || set("add", "friend@example.com") != http.StatusSeeOther {
		t.Error("repeating a step fails")
	}
	if m := e.mail.takeOther("friend@example.com"); m != "" {
		t.Errorf("repeating a step emails again: %q", m)
	}

	// Removing ends access, and a new invitation starts from the beginning.
	set("remove", "friend@example.com")
	if code, _, _ := fb.get(page); code != 404 {
		t.Errorf("removed reader: %d", code)
	}
	set("add", "friend@example.com")
	blind("invited again")
	accept()
	set("remove", "friend@example.com")
	if code := set("approve", "friend@example.com"); code != http.StatusConflict {
		t.Errorf("approved after removal: %d", code)
	}

	// The API and CLI go through the same steps, and say so if email is down.
	e.mail.fail = true
	up, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_i", "secret plan", "more"), Grants: []string{"cli@example.com"}})
	if err != nil || len(up.Grants) != 0 || len(up.Invites) != 1 || up.Invites[0].Emailed || up.Invites[0].Accepted {
		t.Fatalf("upload: %+v %v", up, err)
	}
	e.mail.fail = false
	if _, err := owner.Grants(ctx, res.ID, &api.GrantsRequest{Approve: []string{"cli@example.com"}}); !api.IsStatus(err, http.StatusUnprocessableEntity) {
		t.Errorf("API approval before accepting: %v", err)
	}
	if _, err := e.db.AcceptInvite(ctx, res.ID, "cli@example.com"); err != nil {
		t.Fatal(err)
	}
	if l, err := owner.MyTraces(ctx, "", ""); err != nil || len(l) != 1 || len(l[0].Invites) != 1 || !l[0].Invites[0].Accepted {
		t.Errorf("list: %+v %v", l, err)
	}
	if got, err := owner.Grants(ctx, res.ID, &api.GrantsRequest{Approve: []string{"cli@example.com"}}); err != nil || len(got.Grants) != 1 || len(got.Invites) != 0 {
		t.Errorf("API approval: %+v %v", got, err)
	}

	// Invitations end when the session is unshared.
	if got, err := owner.Grants(ctx, res.ID, &api.GrantsRequest{Add: []string{"late@example.com"}}); err != nil || !got.Invites[0].Emailed {
		t.Fatalf("invite: %+v %v", got, err)
	}
	if err := owner.Unshare(ctx, res.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.AcceptInvite(ctx, res.ID, "late@example.com"); !errors.Is(err, errNotFound) {
		t.Errorf("accepted an unshared session: %v", err)
	}
	if ok, _ := e.db.CanSignIn(ctx, "late@example.com"); ok {
		t.Error("an invitation to an unshared session still lets them sign in")
	}
}

// Nobody but the owner and people they name can read a session, until the owner
// shares it with the team.
func TestPrivateByDefault(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	alice := e.member("alice@example.com")
	e.member("bob@example.com")
	if err := e.db.SetUserRole(ctx, "root@example.com", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	res, err := alice.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_p", "private plan")})
	if err != nil || res.Team || len(res.Grants) != 0 {
		t.Fatalf("new share: %+v %v", res, err)
	}
	page := "/t/" + res.ID
	owner, bob, root := e.browser(), e.browser(), e.browser()
	owner.signIn("alice@example.com", "")
	bob.signIn("bob@example.com", "")
	root.signIn("root@example.com", "")
	check := func(when string, visible bool) {
		t.Helper()
		want := 404
		if visible {
			want = 200
		}
		for who, b := range map[string]*browser{"member": bob, "admin": root} {
			if code, _, _ := b.get(page); code != want {
				t.Errorf("%s: %s opens it: %d", when, who, code)
			}
			if code, _, _ := b.get(page + "?rev=1"); code != want {
				t.Errorf("%s: %s opens a revision: %d", when, who, code)
			}
			if _, body, _ := b.get("/"); strings.Contains(body, "Demo ses_p") != visible {
				t.Errorf("%s: %s's list is wrong", when, who)
			}
			if _, body, _ := b.get("/dashboard?period=all"); strings.Contains(body, "alice@example.com") != visible {
				t.Errorf("%s: %s's dashboard is wrong", when, who)
			}
		}
	}
	check("new", false)
	_, body, _ := owner.get(page)
	if !strings.Contains(body, "Only you") {
		t.Error("the page doesn't tell the owner it's private")
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)[1]
	set := func(b *browser, form url.Values) int {
		t.Helper()
		form.Set("csrf", csrf)
		code, _, _ := b.post(page+"/access", form, "")
		return code
	}

	if code := set(owner, url.Values{"team": {"on"}}); code != http.StatusSeeOther {
		t.Fatalf("share with team: %d", code)
	}
	check("shared with the team", true)
	// Uploading again without asking for the team doesn't take it away.
	if res, err := alice.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_p", "private plan", "more")}); err != nil || !res.Team {
		t.Errorf("re-share: %+v %v", res, err)
	}
	// Only the owner has the controls.
	_, body, _ = bob.get(page)
	if strings.Contains(body, page+"/access") || !strings.Contains(body, "The team") {
		t.Error("a member's page has the wrong access section")
	}
	bobCSRF := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)[1]
	if code, _, _ := bob.post(page+"/access", url.Values{"csrf": {bobCSRF}, "add": {"x@example.com"}}, ""); code != 404 {
		t.Errorf("member changes access: %d", code)
	}
	if code := set(owner, url.Values{"team": {"off"}}); code != http.StatusSeeOther {
		t.Fatalf("stop sharing: %d", code)
	}
	check("taken back", false)
	if res, err := alice.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_p", "private plan", "more", "again")}); err != nil || res.Team {
		t.Errorf("an update shared it with the team again: %+v %v", res, err)
	}

	if code := set(owner, url.Values{"add": {"not an email"}}); code != http.StatusBadRequest {
		t.Errorf("bad address: %d", code)
	}
	if code := set(owner, url.Values{"add": {"Bob@Example.com"}}); code != http.StatusSeeOther {
		t.Errorf("add person: %d", code)
	}
	e.letIn(res.ID, "bob@example.com")
	if code, body, _ := bob.get(page); code != 200 || !strings.Contains(body, "private plan") {
		t.Errorf("added person opens it: %d", code)
	}
	if code, _, _ := root.get(page); code != 404 {
		t.Errorf("admin opens it: %d", code)
	}
	on := true
	if got, err := alice.Grants(ctx, res.ID, &api.GrantsRequest{Team: &on}); err != nil || !got.Team || len(got.Grants) != 1 {
		t.Errorf("team access over the API: %+v %v", got, err)
	}
}

// Traces shared before private-by-default stay readable by the team.
func TestMigrationKeepsOldTracesShared(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := e.db.pool.Exec(ctx, `ALTER TABLE traces DROP COLUMN team;
		DELETE FROM schema_migrations WHERE name = 'migrations/003_private_by_default.sql';
		INSERT INTO users (email, role) VALUES ('old@example.com', 'member');
		INSERT INTO traces (id, owner_email, agent, session_id, current_rev) VALUES ('old', 'old@example.com', 'opencode', 's1', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := e.db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	e.member("m@example.com")
	if _, err := e.db.ViewableTrace(ctx, "old", "m@example.com"); err != nil {
		t.Errorf("old trace: %v", err)
	}
	if _, err := e.member("old@example.com").Upload(ctx, &api.UploadRequest{Trace: sampleTrace("s2", "hi")}); err != nil {
		t.Fatal(err)
	}
	if rows, err := e.db.VisibleTraces(ctx, "m@example.com", traceFilter{}, 10); err != nil || len(rows) != 1 {
		t.Errorf("member sees %d traces, want only the old one (%v)", len(rows), err)
	}
}

func TestNotesAndSearch(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	alice := e.member("alice@example.com")
	e.member("bob@example.com")
	note := func(id, kind, title, text string) *trace.Trace {
		return &trace.Trace{SchemaVersion: trace.SchemaVersion, Agent: trace.NoteAgent, NoteType: kind, SessionID: id, Title: title,
			Cwd: "shop", Messages: []trace.Message{{Role: trace.RoleAssistant, Text: text}}}
	}
	res, err := alice.Upload(ctx, &api.UploadRequest{Trace: note("note_1", "bug", "Checkout hangs", "**Cause:** a zebra lock."), Team: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Upload(ctx, &api.UploadRequest{Trace: note("note_2", "lesson", "Private lesson", "zebra again")}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_z", "no stripes here"), Team: true}); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]*trace.Trace{
		"unknown type": note("n", "rant", "t", "x"), "no title": note("n", "bug", " ", "x"), "no text": note("n", "bug", "t", ""),
		"too long": note("n", "bug", "t", strings.Repeat("x", 2*trace.MaxNoteBytes+1)),
	} {
		if _, err := alice.Upload(ctx, &api.UploadRequest{Trace: bad}); !api.IsStatus(err, http.StatusBadRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}

	bob := e.browser()
	bob.signIn("bob@example.com", "")
	for path, want := range map[string][3]bool{ // note, private note, session
		"/":                      {true, false, true},
		"/?kind=notes":           {true, false, false},
		"/?kind=sessions":        {false, false, true},
		"/?q=zebra":              {true, false, false},
		"/?q=zebra&owner=x@x.co": {false, false, false},
		"/?q=%22%29%27%3A*%00":   {false, false, false},
	} {
		code, body, _ := bob.get(path)
		got := [3]bool{strings.Contains(body, "Checkout hangs"), strings.Contains(body, "Private lesson"), strings.Contains(body, "Demo ses_z")}
		if code != 200 || (got != want && !strings.Contains(path, "%22")) || got[1] {
			t.Errorf("%s: %d, shows %v, want %v", path, code, got, want)
		}
	}
	code, body, _ := bob.get("/t/" + res.ID)
	if code != 200 || !strings.Contains(body, "Bug solved") || !strings.Contains(body, "<strong>Cause:</strong>") || strings.Contains(body, `class="thread"`) {
		t.Errorf("note page: %d", code)
	}
	if rows, err := e.db.DashboardTraces(ctx, "bob@example.com", time.Time{}); err != nil || len(rows) != 1 {
		t.Errorf("dashboard counts %d sessions, want 1 (%v)", len(rows), err)
	}
}

func TestSearchAndReadAPI(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	alice, bob, guest := e.member("alice@example.com"), e.member("bob@example.com"), e.roleClient("guest@example.com", RoleGuest)
	up := func(tr *trace.Trace, team bool, to ...string) string {
		t.Helper()
		res, err := alice.Upload(ctx, &api.UploadRequest{Trace: tr, Team: team, Grants: to})
		if err != nil {
			t.Fatal(err)
		}
		return res.ID
	}
	note := &trace.Trace{SchemaVersion: trace.SchemaVersion, Agent: trace.NoteAgent, NoteType: "bug", SessionID: "note_1", Title: "Resolver retries",
		Cwd: "shop", Messages: []trace.Message{{Role: trace.RoleAssistant, Text: "**Cause:** the podman dns timeout was too short."}}}
	noteID := up(note, true)
	ses := sampleTrace("ses_1", "hello", strings.Repeat("filler ", 2000)+"podman dns timeouts everywhere", "unrelated")
	ses.Messages = append(ses.Messages, trace.Message{Role: trace.RoleAssistant, Text: "Checking.", Tools: []trace.Tool{
		{Name: "bash", Input: map[string]any{"command": "dig walrus.test"}, Output: "connection refused by gateway", Error: true},
		{Name: "bash", Input: map[string]any{"command": "true"}, Output: "quietly fine"}}})
	sesID := up(ses, true)
	secretID := up(sampleTrace("ses_2", "podman dns timeout in private"), false, "guest@example.com")

	search := func(c *api.Client, q, kind string) []string {
		t.Helper()
		res, err := c.Search(ctx, &api.SearchRequest{Query: q, Kind: kind})
		if err != nil {
			t.Fatal(q, err)
		}
		ids := []string{}
		for _, r := range res.Results {
			ids = append(ids, r.ID)
		}
		return ids
	}
	for _, c := range []struct {
		q, kind string
		want    []string
	}{
		{"podman dns timeout", "", []string{noteID, sesID}},
		{"the podman timeouts", "", []string{noteID, sesID}},    // another form, and a common word
		{"podman dns missingword", "", []string{noteID, sesID}}, // two of three
		{"podman absent missingword", "", nil},                  // one of three
		{"retry", "", []string{noteID}},
		{"podman", "notes", []string{noteID}},
		{"podman", "sessions", []string{sesID}},
		{"podman -everywhere", "", []string{noteID}},
		{`"dns podman"`, "", nil},
		{`"podman dns"`, "", []string{noteID, sesID}},
		{"refused gateway", "", []string{sesID}}, // what a failed command printed
		{"quietly", "", nil},                     // but not what others did
		{"private", "", nil},
		{`' ) | :* & \\ "`, "", nil},
		{"the", "", []string{noteID}},
	} {
		if got := search(bob, c.q, c.kind); !slices.Equal(got, c.want) && len(got)+len(c.want) > 0 {
			t.Errorf("%q %s: %v, want %v", c.q, c.kind, got, c.want)
		}
	}
	if got := search(alice, "private", ""); !slices.Equal(got, []string{secretID}) {
		t.Errorf("the owner finds %v", got)
	}

	// An invitation isn't access.
	unreadable := func(c *api.Client, id string) {
		t.Helper()
		if _, err := c.Read(ctx, id, &api.ReadRequest{}); !api.IsStatus(err, http.StatusNotFound) {
			t.Errorf("read: %v", err)
		}
	}
	if got := search(guest, "podman", ""); len(got) != 0 {
		t.Errorf("a guest finds %v", got)
	}
	unreadable(guest, secretID)
	unreadable(guest, sesID)
	unreadable(bob, secretID)
	unreadable(bob, "missing")
	e.letIn(secretID, "guest@example.com")
	if got := search(guest, "podman", ""); !slices.Equal(got, []string{secretID}) {
		t.Errorf("an approved guest finds %v", got)
	}

	res, err := bob.Search(ctx, &api.SearchRequest{Query: "podman timeout", Kind: "sessions"})
	if err != nil {
		t.Fatal(err)
	}
	if r := res.Results[0]; r.Message != 2 || !strings.Contains(r.Excerpt, "podman dns timeouts") || len(r.Excerpt) > 400 ||
		r.Mine || r.Owner != "alice@example.com" || r.Project != "repo" || r.Type != "session" {
		t.Errorf("result: %+v", r)
	}

	read := func(id string, req api.ReadRequest) *api.ReadResponse {
		t.Helper()
		out, err := bob.Read(ctx, id, &req)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if r := read(noteID, api.ReadRequest{Find: "nothing"}); len(r.Parts) != 1 || r.Parts[0].Text != note.Messages[0].Text || r.Type != "bug" {
		t.Errorf("note: %+v", r)
	}
	if r := read(sesID, api.ReadRequest{Find: "podman timeout"}); len(r.Parts) != 1 || r.Found != 1 || r.Parts[0].Message != 2 || !r.Parts[0].Cut ||
		!strings.Contains(r.Parts[0].Text, "podman dns timeouts") {
		t.Errorf("find: %+v", r)
	}
	if r := read(sesID, api.ReadRequest{}); len(r.Parts) != 4 || r.Next != 0 || r.Messages != 4 ||
		!strings.Contains(r.Parts[3].Text, "[bash] dig walrus.test\n[failed] connection refused") {
		t.Errorf("page: %+v", r)
	}
	if r := read(sesID, api.ReadRequest{Message: 2}); len(r.Parts) != 1 || r.Parts[0].Cut || len(r.Parts[0].Text) < 14000 {
		t.Errorf("one message: %+v", r)
	}
	if _, err := bob.Read(ctx, sesID, &api.ReadRequest{Message: 5}); !api.IsStatus(err, http.StatusBadRequest) {
		t.Errorf("past the end: %v", err)
	}
	for _, req := range []api.SearchRequest{{Query: " "}, {Query: strings.Repeat("x", 501)}, {Query: "x", Kind: "people"}} {
		if _, err := bob.Search(ctx, &req); !api.IsStatus(err, http.StatusBadRequest) {
			t.Errorf("%.20q: %v", req.Query, err)
		}
	}

	if err := e.db.SetUser(ctx, "ci@example.com", RoleMember, KindBot); err != nil {
		t.Fatal(err)
	}
	bot := e.tokenClient("ci@example.com")
	if _, err := bot.Search(ctx, &api.SearchRequest{Query: "podman"}); !api.IsStatus(err, http.StatusForbidden) {
		t.Errorf("bot search: %v", err)
	}
	if _, err := bot.Read(ctx, sesID, &api.ReadRequest{}); !api.IsStatus(err, http.StatusForbidden) {
		t.Errorf("bot read: %v", err)
	}

	if err := alice.Unshare(ctx, noteID); err != nil {
		t.Fatal(err)
	}
	unreadable(bob, noteID)
	if got := search(bob, "podman", ""); !slices.Equal(got, []string{sesID}) {
		t.Errorf("after unsharing: %v", got)
	}
}

// Words that are near each other count for more than words scattered over a session.
func TestSearchPrefersWordsTogether(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := e.member("a@example.com")
	gap := strings.Repeat(" filler", 200)
	for id, text := range map[string]string{"together": "x" + gap + " podman dns timeout", "apart": "podman" + gap + " dns" + gap + " timeout" + gap + " podman podman"} {
		if _, err := c.Upload(ctx, &api.UploadRequest{Trace: sampleTrace(id, text)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, limit := range []int{1, 5} {
		res, err := c.Search(ctx, &api.SearchRequest{Query: "podman dns timeout", Limit: limit})
		if err != nil || len(res.Results) != min(limit, 2) || res.Results[0].Title != "Demo together" || !strings.Contains(res.Results[0].Excerpt, "podman dns timeout") {
			t.Errorf("limit %d: %+v %v", limit, res, err)
		}
	}
}

func TestFindShowsWhatMatches(t *testing.T) {
	tr := sampleTrace("s")
	for range 20 {
		tr.Messages = append(tr.Messages, trace.Message{Role: trace.RoleAssistant, Text: "ok", Tools: []trace.Tool{
			{Name: "bash", Output: strings.Repeat("noise ", 5000)},
			{Name: "bash", Output: strings.Repeat("noise ", 5000) + "zebra" + strings.Repeat(" noise", 5000)}}})
	}
	q := &searchQuery{terms: []queryTerm{{text: "zebra", re: wordRe("zebra", "zebra")}}}
	parts, found := findParts(tr, q)
	if found != 20 || len(parts) < 10 {
		t.Fatalf("shows %d of %d", len(parts), found)
	}
	for _, p := range parts {
		if strings.Count(p.Text, "[bash]") != 1 || !strings.Contains(p.Text, "zebra") || !p.Cut {
			t.Fatalf("message %d: %.80q", p.Message, p.Text)
		}
	}
}

func TestReadPages(t *testing.T) {
	var texts []string
	for range 30 {
		texts = append(texts, strings.Repeat("héllo ", 1000))
	}
	tr := sampleTrace("s", texts...)
	seen, from := 0, 1
	for from > 0 {
		var parts []api.Part
		size := 0
		parts, next := pageParts(tr, from)
		for _, p := range parts {
			if seen++; p.Message != seen || !p.Cut || !utf8.ValidString(p.Text) {
				t.Fatalf("message %d, want %d", p.Message, seen)
			}
			size += len(p.Text)
		}
		if size > readBytes {
			t.Fatalf("a page of %d bytes", size)
		}
		from = next
	}
	if seen != 30 {
		t.Errorf("saw %d messages", seen)
	}
}

// CLIs from before v0.4 leave IP addresses in. The server removes them.
func TestServerRemovesDetails(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	res, err := e.member("o@example.com").Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_ip", "ssh root@93.184.216.34")})
	if err != nil {
		t.Fatal(err)
	}
	key, err := e.db.RevisionKey(ctx, res.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := e.objects.Get(ctx, key); err != nil || strings.Contains(string(data), "93.184") || !strings.Contains(string(data), "[REDACTED:ip_address]") {
		t.Errorf("stored: %s %v", data, err)
	}
	var found int
	if err := e.db.pool.QueryRow(ctx, `SELECT count(*) FROM traces WHERE search @@ websearch_to_tsquery('simple', '93.184.216.34')`).Scan(&found); err != nil || found != 0 {
		t.Errorf("search still has it: %d %v", found, err)
	}
}

func TestCleanStoredRevisions(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.member("owner@example.com")
	res, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_c", "first")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_c", "first", "second")}); err != nil {
		t.Fatal(err)
	}
	// Put back what an older server would have stored.
	const private = "ssh root@93.184.216.34 for ada@acme-robotics.com at Acme"
	revs, err := e.db.StoredRevisions(ctx)
	if err != nil || len(revs) != 2 {
		t.Fatal(revs, err)
	}
	read := func(rev int) (string, string) {
		t.Helper()
		key, err := e.db.RevisionKey(ctx, res.ID, rev)
		if err != nil {
			t.Fatal(err)
		}
		data, err := e.objects.Get(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		return key, string(data)
	}
	for _, r := range revs {
		key, data := read(r.Rev)
		if err := e.objects.Delete(ctx, key); err != nil {
			t.Fatal(err)
		}
		if err := e.objects.Put(ctx, key, []byte(strings.Replace(data, "first", private, 1))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.db.pool.Exec(ctx, `UPDATE traces SET title = 'For ada@acme-robotics.com', search = to_tsvector('simple', $1)`, private); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	b.signIn("owner@example.com", "/")
	page := func(rev string) string { _, body, _ := b.get("/t/" + res.ID + "?rev=" + rev); return body }
	if !strings.Contains(page("1"), "93.184.216.34") { // and now it's cached
		t.Fatal("the setup didn't work")
	}

	known := []redact.Known{{Kind: redact.KindName, Value: "acme"}}
	clean := func(write bool) (n int) {
		t.Helper()
		for _, r := range revs {
			found, err := CleanRevision(ctx, e.db, e.objects, r, known, write)
			if err != nil {
				t.Fatal(err)
			}
			n += len(found)
		}
		return n
	}
	oldKey, before := read(1)
	if clean(false) == 0 {
		t.Error("the preview found nothing")
	}
	if key, data := read(1); key != oldKey || data != before {
		t.Error("the preview changed something")
	}
	clean(true)
	if clean(false) != 0 {
		t.Error("something is left after cleaning")
	}
	if e.objects.Len() != 2 {
		t.Errorf("%d files, want 2", e.objects.Len())
	}
	if _, err := e.objects.Get(ctx, oldKey); err == nil {
		t.Error("the original is still there")
	}
	for _, rev := range []string{"1", "2"} {
		n, _ := strconv.Atoi(rev)
		_, data := read(n)
		for _, text := range []string{data, page(rev)} {
			if strings.Contains(text, "93.184") || strings.Contains(text, "ada@") || strings.Contains(text, "at Acme") {
				t.Errorf("rev %s still has private details", rev)
			}
		}
		if !strings.Contains(data, "[EMAIL_1] at [NAME_1]") {
			t.Errorf("rev %s: %s", rev, data)
		}
	}
	var stale int
	if err := e.db.pool.QueryRow(ctx, `SELECT count(*) FROM traces WHERE title LIKE '%ada%' OR search @@ websearch_to_tsquery('simple', 'acme')`).Scan(&stale); err != nil || stale != 0 {
		t.Errorf("title or search still has it: %d %v", stale, err)
	}
	// Uploads still line up with what's stored.
	up, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_c", "first", "second", "third")})
	if err != nil || up.Rev != 3 || up.ID != res.ID {
		t.Errorf("upload after cleaning: %+v %v", up, err)
	}
}

func TestPurge(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.member("owner@example.com")
	res, _ := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_p", "oops")})
	if _, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_p", "oops", "more")}); err != nil {
		t.Fatal(err)
	}
	if e.objects.Len() != 2 {
		t.Fatalf("objects before purge: %d", e.objects.Len())
	}
	n, err := PurgeTrace(ctx, e.db, e.objects, res.ID)
	if err != nil || n != 2 || e.objects.Len() != 0 {
		t.Fatalf("purge: n=%d err=%v objects=%d", n, err, e.objects.Len())
	}
	if _, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_p", "oops")}); !api.IsStatus(err, http.StatusConflict) {
		t.Errorf("re-upload after purge: %v", err)
	}
	if _, err := PurgeTrace(ctx, e.db, e.objects, "nope"); err == nil {
		t.Error("purging a missing trace should fail")
	}
}

func TestRevisionPicker(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.member("owner@example.com")
	res, _ := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_r", "one")})
	if _, err := owner.Upload(ctx, &api.UploadRequest{Trace: sampleTrace("ses_r", "one", "two")}); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	b.signIn("owner@example.com", "")
	_, body, _ := b.get("/t/" + res.ID)
	if !strings.Contains(body, `?rev=1"`) || !strings.Contains(body, "rev 2") {
		t.Errorf("picker missing")
	}
	_, body, _ = b.get("/t/" + res.ID + "?rev=1")
	if !strings.Contains(body, "an older revision") {
		t.Errorf("old revision notice missing")
	}

	// Stats were recorded.
	var calls int
	if err := e.db.pool.QueryRow(ctx, `SELECT (stats->>'user_messages')::int FROM revisions WHERE trace_id = $1 AND rev = 2`, res.ID).Scan(&calls); err != nil || calls != 2 {
		t.Errorf("stats: %d %v", calls, err)
	}
}
