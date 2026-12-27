package server

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Status-Labs/openknow/internal/api"
	"github.com/Status-Labs/openknow/internal/trace"
)

var totalRe = regexp.MustCompile(`<dt>([^<]+)</dt><dd>([\d,]+)`)

func totals(body string) map[string]string {
	m := map[string]string{}
	for _, x := range totalRe.FindAllStringSubmatch(body, -1) {
		m[x[1]] = x[2]
	}
	return m
}

func wantTotals(t *testing.T, body, sessions, people, messages, tools string) {
	t.Helper()
	got := totals(body)
	want := map[string]string{"Sessions": sessions, "Active people": people, "Messages": messages, "Tool calls": tools}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

func TestDashboard(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	upload := func(c *api.Client, tr *trace.Trace, grants ...string) string {
		t.Helper()
		res, err := c.Upload(ctx, &api.UploadRequest{Trace: tr, Grants: grants, Team: true})
		if err != nil {
			t.Fatal(err)
		}
		e.letIn(res.ID, grants...)
		return res.ID
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.db.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	withTools := func(tr *trace.Trace, names ...string) *trace.Trace {
		m := trace.Message{Role: trace.RoleAssistant, Text: "ok"}
		for _, n := range names {
			m.Tools = append(m.Tools, trace.Tool{Name: n})
		}
		tr.Messages = append(tr.Messages, m)
		return tr
	}

	alice, bob := e.member("alice@example.com"), e.member("bob@example.com")
	// Shared twice: only the second revision (3 messages, 3 tool calls) counts.
	upload(alice, withTools(sampleTrace("ses_1", "one"), "bash"))
	upload(alice, withTools(sampleTrace("ses_1", "one", "two"), "bash", "bash", "edit"))
	// Older than 30 days, and from before stats were stored.
	old := upload(bob, sampleTrace("ses_2", "old"))
	exec(`UPDATE traces SET updated_at = now() - interval '45 days' WHERE id = $1`, old)
	exec(`UPDATE revisions SET stats = '{}' WHERE trace_id = $1`, old)
	// Shared today, but it last ran 45 days ago.
	stale := sampleTrace("ses_7", "ran long ago")
	stale.UpdatedAt = time.Now().AddDate(0, 0, -45)
	upload(bob, stale)
	// Unshared traces don't count.
	if err := bob.Unshare(ctx, upload(bob, sampleTrace("ses_3", "gone"))); err != nil {
		t.Fatal(err)
	}
	if err := e.db.SetUser(ctx, "ci@example.com", RoleMember, KindBot); err != nil {
		t.Fatal(err)
	}
	upload(e.tokenClient("ci@example.com"), withTools(sampleTrace("ses_4", "nightly"), "bash"))
	// Owned by someone who is a guest now: visible only to those it was granted to.
	carol := e.member("carol@example.com")
	upload(carol, sampleTrace("ses_5", "mine"), "bob@example.com")
	if err := e.db.SetUserRole(ctx, "carol@example.com", RoleGuest); err != nil {
		t.Fatal(err)
	}

	a := e.browser()
	a.signIn("alice@example.com", "/dashboard")
	code, body, _ := a.get("/dashboard")
	if code != 200 {
		t.Fatalf("dashboard: %d", code)
	}
	wantTotals(t, body, "2", "1", "5", "4")
	if strings.Contains(body, "carol@example.com") {
		t.Error("alice sees a trace that wasn't shared with her")
	}
	if !strings.Contains(body, "+ 1 bot") || !strings.Contains(body, "chip-bot") {
		t.Error("the bot isn't marked")
	}
	if !strings.Contains(body, `<span class="bar-name">bash</span><span class="bar-count">3</span>`) {
		t.Error("wrong bash count")
	}
	if strings.Contains(body, " style=") {
		t.Error("the CSP blocks inline styles")
	}
	if n := strings.Count(body, `<rect class="col" x=`); n != 30 {
		t.Errorf("%d bars, want 30", n)
	}

	_, body, _ = a.get("/dashboard?period=all")
	wantTotals(t, body, "4", "2", "7", "4")
	if !strings.Contains(body, "missing for 1 session ") {
		t.Error("no note about sessions without stats")
	}

	// Most recent first by default, or by the chosen column.
	order := func(path, first, second string) {
		t.Helper()
		_, body, _ := a.get(path)
		_, body, _ = strings.Cut(body, `<table class="people">`)
		if i, j := strings.Index(body, first), strings.Index(body, second); i < 0 || j < 0 || i > j {
			t.Errorf("%s: want %s before %s", path, first, second)
		}
	}
	order("/dashboard", "ci@example.com", "alice@example.com")
	order("/dashboard?sort=messages", "alice@example.com", "ci@example.com")

	b := e.browser()
	b.signIn("bob@example.com", "")
	_, body, _ = b.get("/dashboard")
	wantTotals(t, body, "3", "2", "6", "4")

	// Trace pages link to the dashboard for the team, not for guests.
	shared := upload(alice, sampleTrace("ses_6", "for a guest"), "guest@example.com")
	g := e.browser()
	g.signIn("guest@example.com", "")
	const link = `href="/dashboard"`
	if _, body, _ := a.get("/t/" + shared); !strings.Contains(body, link) {
		t.Error("no dashboard link on a member's trace page")
	}
	if code, body, _ := g.get("/t/" + shared); code != 200 || strings.Contains(body, link) {
		t.Errorf("guest trace page: %d, or it links to the dashboard", code)
	}

	// The people table links to one person's traces.
	if _, body, _ := a.get("/?owner=alice%40example.com"); !strings.Contains(body, "Demo ses_1") || strings.Contains(body, "Demo ses_4") {
		t.Error("the owner filter doesn't work")
	}
	if _, body, _ := a.get("/?owner=carol%40example.com"); strings.Contains(body, "Demo ses_5") {
		t.Error("the owner filter shows a trace alice can't see")
	}
}

func TestDashboardIsForTheTeam(t *testing.T) {
	e := setup(t)
	if code, _, h := e.browser().get("/dashboard"); code != http.StatusSeeOther || h.Get("Location") != "/login?next=/dashboard" {
		t.Errorf("signed out: %d %s", code, h.Get("Location"))
	}
	if err := e.db.EnsureGuest(context.Background(), "guest@example.com"); err != nil {
		t.Fatal(err)
	}
	g := e.browser()
	g.signIn("guest@example.com", "")
	if code, _, _ := g.get("/dashboard"); code != 404 {
		t.Errorf("guest: %d", code)
	}
	if _, body, _ := g.get("/"); strings.Contains(body, `href="/dashboard"`) {
		t.Error("guests see a dashboard link")
	}
	e.member("m@example.com")
	m := e.browser()
	m.signIn("m@example.com", "")
	if _, body, _ := m.get("/"); !strings.Contains(body, `href="/dashboard"`) {
		t.Error("members don't see a dashboard link")
	}
	if code, body, _ := m.get("/dashboard"); code != 200 || !strings.Contains(body, "No sessions in the last 30 days") {
		t.Errorf("empty dashboard: %d", code)
	}
}

func TestLastRun(t *testing.T) {
	shared := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	ran := shared.AddDate(0, 0, -3)
	for _, c := range []struct{ ended, want time.Time }{
		{ran, ran},
		{time.Time{}, shared},
		{time.Unix(0, 0), shared},
		{shared.AddDate(1, 0, 0), shared},
	} {
		if got := lastRun(c.ended, shared); !got.Equal(c.want) {
			t.Errorf("lastRun(%s) = %s, want %s", c.ended, got, c.want)
		}
	}
}

func TestActivityBuckets(t *testing.T) {
	now := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC) // a Friday
	for _, c := range []struct {
		daysAgo int
		every   string
		bars    int
		first   string
	}{
		{0, "day", 1, "Dec 25, 2026"},
		{10, "day", 11, "Dec 15, 2026"},
		{100, "week", 15, "Week of Sep 14, 2026"},
		{1000, "month", 34, "Mar 2024"},
	} {
		traces := []dashboardTrace{{LastRun: now.AddDate(0, 0, -c.daysAgo)}, {LastRun: now}}
		got := activity(traces, time.Time{}, now)
		var sum int
		for _, b := range got.Bars {
			sum += b.Sessions
		}
		if got.Every != c.every || len(got.Bars) != c.bars || got.First != c.first || sum != 2 {
			t.Errorf("%d days: every %s, %d bars from %s, %d sessions", c.daysAgo, got.Every, len(got.Bars), got.First, sum)
		}
	}
}

func TestAxisTop(t *testing.T) {
	for n, want := range map[int]int{1: 1, 3: 4, 9: 10, 11: 20, 41: 60, 100: 100, 101: 200} {
		if got := axisTop(n); got != want {
			t.Errorf("axisTop(%d) = %d, want %d", n, got, want)
		}
	}
}
