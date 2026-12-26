package server

import (
	"cmp"
	"context"
	_ "embed"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Status-Labs/openknow/internal/trace"
)

//go:embed dashboard.html.tmpl
var dashboardTmpl string

//go:embed dashboard.css
var dashboardCSS string

// dashboardTrace is one trace as the dashboard counts it: its current revision only.
type dashboardTrace struct {
	Owner     string
	OwnerKind string
	Agent     string
	Model     string
	Messages  int
	ToolCalls int
	LastRun   time.Time
	HasStats  bool // false for revisions uploaded before stats were stored
	Stats     trace.Stats
}

// DashboardTraces returns the traces email may see whose session last ran at or
// after since, with the stats of their current revision.
func (d *DB) DashboardTraces(ctx context.Context, email string, since time.Time) ([]dashboardTrace, error) {
	rows, err := d.pool.Query(ctx, `SELECT t.owner_email, o.kind, t.agent, t.model, t.message_count, t.tool_count,
		  t.updated_at, r.stats <> '{}'::jsonb, r.stats
		FROM traces t
		JOIN users o ON o.email = t.owner_email
		JOIN revisions r ON r.trace_id = t.id AND r.rev = t.current_rev
		WHERE t.agent <> 'note' AND t.updated_at >= $2 AND `+visibleTo, email, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []dashboardTrace
	for rows.Next() {
		var t dashboardTrace
		var shared time.Time
		if err := rows.Scan(&t.Owner, &t.OwnerKind, &t.Agent, &t.Model, &t.Messages, &t.ToolCalls,
			&shared, &t.HasStats, &t.Stats); err != nil {
			return nil, err
		}
		// The query can filter on the share date because a session never counts later than that.
		t.LastRun = lastRun(t.Stats.EndedAt, shared)
		if t.LastRun.Before(since) {
			continue
		}
		// Older rows have no tool_count, but may have stats.
		t.ToolCalls = max(t.ToolCalls, t.Stats.ToolCalls)
		out = append(out, t)
	}
	return out, rows.Err()
}

// lastRun is when the session ended, or when it was shared if that's missing or
// implausible: the CLI sends it, so it can come from a wrong clock.
func lastRun(ended, shared time.Time) time.Time {
	if ended.Year() < 2020 || ended.After(shared) {
		return shared
	}
	return ended
}

type dashboardOption struct {
	Key, Label, URL string
	Current         bool
}

type personRow struct {
	Email     string
	Bot       bool
	URL       string // their traces
	Sessions  int
	Messages  int
	ToolCalls int
	LastRun   time.Time
}

type breakdownRow struct {
	Name  string
	Count int
	Pct   string // of the largest row, for the bar
}

type breakdown struct {
	Title string
	Unit  string
	Rows  []breakdownRow
	Note  string
}

type activityBar struct {
	Label    string
	Sessions int
	Messages int
	X, Y, H  string // in the chart's 0-100 high viewBox, one unit wide per bar
}

type activityChart struct {
	Every string // "day", "week" or "month"
	Bars  []activityBar
	Top   int // value of the top grid line
	Mid   int // value of the middle one, 0 to leave it out
	First string
	Last  string
}

type dashboardView struct {
	Period    string // e.g. "the last 30 days"
	Periods   []dashboardOption
	Sorts     []dashboardOption
	Sessions  int
	People    int
	Bots      int
	Messages  int
	ToolCalls int
	Activity  activityChart
	Persons   []personRow
	Breakdown []breakdown
}

var dashboardPeriods = []struct {
	key, label, text string
	days             int // 0 for everything
}{
	{"7d", "7 days", "the last 7 days", 7},
	{"30d", "30 days", "the last 30 days", 30},
	{"90d", "90 days", "the last 90 days", 90},
	{"all", "All time", "all time", 0},
}

const defaultPeriod = 1 // 30 days

// The first is the default: recent activity rather than a ranking by volume.
var dashboardSorts = []struct {
	key, label string
	less       func(a, b personRow) int
}{
	{"recent", "Last active", func(a, b personRow) int { return b.LastRun.Compare(a.LastRun) }},
	{"person", "Person", func(a, b personRow) int { return 0 }},
	{"sessions", "Sessions", func(a, b personRow) int { return b.Sessions - a.Sessions }},
	{"messages", "Messages", func(a, b personRow) int { return b.Messages - a.Messages }},
	{"tools", "Tool calls", func(a, b personRow) int { return b.ToolCalls - a.ToolCalls }},
}

// handleDashboard shows usage across the team. Guests get the usual 404.
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request, sess *session) {
	if sess == nil {
		http.Redirect(w, r, "/login?next=/dashboard", http.StatusSeeOther)
		return
	}
	if !sess.Team() {
		s.notFound(w, r, sess)
		return
	}
	period, sort := defaultPeriod, 0
	for i, p := range dashboardPeriods {
		if p.key == r.URL.Query().Get("period") {
			period = i
		}
	}
	for i, o := range dashboardSorts {
		if o.key == r.URL.Query().Get("sort") {
			sort = i
		}
	}
	now := s.now().UTC()
	var since time.Time
	if days := dashboardPeriods[period].days; days > 0 {
		since = startOfDay(now).AddDate(0, 0, 1-days) // today counts as a day
	}
	traces, err := s.db.DashboardTraces(r.Context(), sess.Email, since)
	if err != nil {
		s.log.Error("load dashboard", "err", err)
		s.errorPage(w, r, sess, http.StatusInternalServerError, "Something went wrong", "Please try again in a moment.")
		return
	}

	v := summarize(traces, since, now)
	v.Period = dashboardPeriods[period].text
	slices.SortStableFunc(v.Persons, dashboardSorts[sort].less)
	link := func(p, o int) string {
		q := url.Values{"period": {dashboardPeriods[p].key}}
		if o > 0 {
			q.Set("sort", dashboardSorts[o].key)
		}
		return "/dashboard?" + q.Encode()
	}
	for i, p := range dashboardPeriods {
		v.Periods = append(v.Periods, dashboardOption{p.key, p.label, link(i, sort), i == period})
	}
	for i, o := range dashboardSorts {
		v.Sorts = append(v.Sorts, dashboardOption{o.key, o.label, link(period, i) + "#people", i == sort})
	}
	s.render(w, r, http.StatusOK, "dashboard", pageData{Title: "Dashboard", Wide: true, Session: sess, Dashboard: v})
}

// summarize adds up traces. People come back sorted by email.
func summarize(traces []dashboardTrace, since, now time.Time) *dashboardView {
	v := &dashboardView{Sessions: len(traces)}
	people := map[string]*personRow{}
	agents, models, tools := map[string]int{}, map[string]int{}, map[string]int{}
	var noStats int
	for _, t := range traces {
		v.Messages += t.Messages
		v.ToolCalls += t.ToolCalls
		p := people[t.Owner]
		if p == nil {
			p = &personRow{Email: t.Owner, Bot: t.OwnerKind == KindBot, URL: "/?" + url.Values{"owner": {t.Owner}}.Encode()}
			people[t.Owner] = p
			if p.Bot {
				v.Bots++
			} else {
				v.People++
			}
		}
		p.Sessions++
		p.Messages += t.Messages
		p.ToolCalls += t.ToolCalls
		if t.LastRun.After(p.LastRun) {
			p.LastRun = t.LastRun
		}
		agents[cmp.Or(trace.Agents[t.Agent], t.Agent)]++
		models[cmp.Or(t.Model, "Unknown")]++
		for name, n := range t.Stats.Tools {
			tools[name] += n
		}
		if !t.HasStats {
			noStats++
		}
	}
	for _, p := range people {
		v.Persons = append(v.Persons, *p)
	}
	slices.SortFunc(v.Persons, func(a, b personRow) int { return strings.Compare(a.Email, b.Email) })

	v.Activity = activity(traces, since, now)
	toolRows := newBreakdown("Top tools", "calls", tools)
	if noStats > 0 {
		toolRows.Note = fmt.Sprintf("Tool names are missing for %s shared before stats were recorded.", plural(noStats, "session"))
	}
	v.Breakdown = []breakdown{newBreakdown("Agents", "sessions", agents), newBreakdown("Models", "sessions", models), toolRows}
	return v
}

const breakdownMax = 8

// newBreakdown lists the largest counts and folds the rest into one row.
func newBreakdown(title, unit string, counts map[string]int) breakdown {
	b := breakdown{Title: title, Unit: unit}
	for name, n := range counts {
		b.Rows = append(b.Rows, breakdownRow{Name: name, Count: n})
	}
	slices.SortFunc(b.Rows, func(x, y breakdownRow) int {
		return cmp.Or(y.Count-x.Count, strings.Compare(x.Name, y.Name))
	})
	if len(b.Rows) > breakdownMax {
		rest := breakdownRow{Name: fmt.Sprintf("%d others", len(b.Rows)-breakdownMax+1)}
		for _, r := range b.Rows[breakdownMax-1:] {
			rest.Count += r.Count
		}
		b.Rows = append(b.Rows[:breakdownMax-1], rest)
	}
	var largest int
	for _, r := range b.Rows {
		largest = max(largest, r.Count)
	}
	for i := range b.Rows {
		b.Rows[i].Pct = svgNum(100 * float64(b.Rows[i].Count) / float64(max(largest, 1)))
	}
	return b
}

func startOfDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// activity counts sessions per day, or per week or month over longer spans.
// Every bucket is present, including empty ones. Days are UTC.
func activity(traces []dashboardTrace, since, now time.Time) activityChart {
	if len(traces) == 0 {
		return activityChart{}
	}
	from, to := startOfDay(since), startOfDay(now)
	if since.IsZero() {
		from = to
		for _, t := range traces {
			if day := startOfDay(t.LastRun); day.Before(from) {
				from = day
			}
		}
	}

	c := activityChart{Every: "day"}
	bucket := startOfDay
	next := func(t time.Time) time.Time { return t.AddDate(0, 0, 1) }
	label := func(t time.Time) string { return t.Format("Jan 2, 2006") }
	switch days := int(to.Sub(from).Hours() / 24); {
	case days > 2*365:
		c.Every = "month"
		bucket = func(t time.Time) time.Time { t = startOfDay(t); return t.AddDate(0, 0, 1-t.Day()) }
		next = func(t time.Time) time.Time { return t.AddDate(0, 1, 0) }
		label = func(t time.Time) string { return t.Format("Jan 2006") }
	case days > 92:
		c.Every = "week"
		bucket = func(t time.Time) time.Time { t = startOfDay(t); return t.AddDate(0, 0, -(int(t.Weekday())+6)%7) } // Monday
		next = func(t time.Time) time.Time { return t.AddDate(0, 0, 7) }
		label = func(t time.Time) string { return "Week of " + t.Format("Jan 2, 2006") }
	}

	index := map[time.Time]int{}
	for t := bucket(from); !t.After(to); t = next(t) {
		index[t] = len(c.Bars)
		c.Bars = append(c.Bars, activityBar{Label: label(t)})
	}
	var largest int
	for _, t := range traces {
		i, ok := index[bucket(t.LastRun)]
		if !ok { // the database clock is a little ahead, past midnight
			i = len(c.Bars) - 1
		}
		c.Bars[i].Sessions++
		c.Bars[i].Messages += t.Messages
		largest = max(largest, c.Bars[i].Sessions)
	}
	c.Top = axisTop(largest)
	if c.Top%2 == 0 {
		c.Mid = c.Top / 2
	}
	for i := range c.Bars {
		h := 100 * float64(c.Bars[i].Sessions) / float64(c.Top)
		c.Bars[i].X, c.Bars[i].Y, c.Bars[i].H = svgNum(float64(i)+0.1), svgNum(100-h), svgNum(h)
	}
	c.First, c.Last = c.Bars[0].Label, c.Bars[len(c.Bars)-1].Label
	return c
}

// axisTop rounds n up to 1, 2, 4, 6, 8 or 10 times a power of ten.
func axisTop(n int) int {
	for unit := 1; ; unit *= 10 {
		for _, m := range []int{1, 2, 4, 6, 8, 10} {
			if m*unit >= n {
				return m * unit
			}
		}
	}
}

func svgNum(f float64) string {
	return strconv.FormatFloat(math.Round(f*100)/100, 'f', -1, 64)
}

func plural(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return commas(n) + " " + noun
}

// commas formats n with thousands separators.
func commas(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
