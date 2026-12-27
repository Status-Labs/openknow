// Package redact removes well-known secret shapes from traces, using our own
// rules plus the gitleaks default rule set. It also removes public IP addresses
// and public keys, which aren't secret but are private, and replaces personal
// details such as email addresses with stand-ins.
//
// It is shared by the CLI (which redacts before anything leaves the machine)
// and the server (which re-runs it on every upload and rejects any secret).
// Redaction reduces risk; it cannot guarantee that every secret is caught.
//
// Rules use RE2 (linear time, no lookaround), so boundary conditions that a
// backtracking engine would express as lookbehind/lookahead are checked in
// code. Redaction is idempotent: redacting an already-redacted trace yields no
// findings.
package redact

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Status-Labs/openknow/internal/trace"
)

// Finding describes one redacted secret. Snippet is masked and never contains
// the full secret.
type Finding struct {
	// Message is the 1-based message number, or 0 for trace-level fields.
	Message int    `json:"message,omitempty"`
	Field   string `json:"field"`
	Type    string `json:"type"`
	Label   string `json:"label"`
	Snippet string `json:"snippet"`
	// Detail marks something private that isn't a secret, such as an IP address.
	Detail bool `json:"detail,omitempty"`
	// StandIn is what replaced a personal detail, such as [EMAIL_1]. There's one
	// finding for each, however often it came up (Count).
	StandIn string `json:"stand_in,omitempty"`
	Count   int    `json:"count,omitempty"`
}

// Secrets returns the findings that aren't just details.
func Secrets(all []Finding) []Finding {
	var out []Finding
	for _, f := range all {
		if !f.Detail {
			out = append(out, f)
		}
	}
	return out
}

// Location is a short human-readable position, e.g. "msg 7" or "title".
func (f Finding) Location() string {
	if f.Message > 0 {
		return fmt.Sprintf("msg %d", f.Message)
	}
	return f.Field
}

// Marker returns the replacement text for a secret of the given rule.
func Marker(rule string) string { return "[REDACTED:" + rule + "]" }

const markerPrefix = "[REDACTED"

type charClass func(r rune) bool

func alnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}
func upperDigit(r rune) bool  { return (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') }
func wordChar(r rune) bool    { return alnum(r) || r == '_' }
func wordDash(r rune) bool    { return wordChar(r) || r == '-' }
func alnumDash(r rune) bool   { return alnum(r) || r == '-' }
func envBoundary(r rune) bool { return wordChar(r) || r == '?' || r == '&' }

// Rule is one secret shape.
type Rule struct {
	Name  string
	Label string
	re    *regexp.Regexp
	// secret lists capture groups holding the secret; the first one that
	// participated in the match is replaced. Empty means the whole match.
	secret []int
	// notBefore / notAfter reject matches preceded / followed by these runes.
	notBefore, notAfter charClass
	// keep is an extra filter; returning false leaves the match untouched.
	keep func(s string, m []int) bool
	// maskPrefix is how many leading bytes of a whole-match secret to show
	// in the snippet.
	maskPrefix int
	// detail marks rules for private details rather than secrets.
	detail bool
}

func token(name, label, pattern string, notBefore, notAfter charClass, maskPrefix int) Rule {
	return Rule{Name: name, Label: label, re: regexp.MustCompile(pattern),
		notBefore: notBefore, notAfter: notAfter, maskPrefix: maskPrefix}
}

var (
	placeholderRe = regexp.MustCompile(`(?i)^(?:\$\{?.*|%.*|None|null|nil|true|false|undefined|\.\.\.|\*\*\*|<.*|\[REDACTED[^\]]*\])$`)
	// Example values from docs and help text, e.g. `API_KEY=secret`.
	exampleRe    = regexp.MustCompile(`(?i)^(?:secret|password|passwd|changeme|change_me|example|placeholder|dummy|test|token|api[_-]?key|xxx+|\*+|your[_-].*|my[_-]?(?:secret|password|token|key).*)$`)
	codeExprRe   = regexp.MustCompile(`(?i)^(?:os\.|process\.env|getenv\(|env\.|ENV\[|System\.getenv|request\.|self\.|this\.|ctx\.|cfg\.|config\.|settings\.)`)
	envSkipKeyRe = regexp.MustCompile(`(?:^|_)TOKENS(?:_|$)|(?:^|_)TOKEN_(?:COUNT|LIMIT|LEN|LENGTH)(?:_|$)|(?:^|_)(?:TTL|TIMEOUT|EXPIRY|EXPIRES|INTERVAL|WINDOW|SIZE)(?:_|$)`)
)

func isPlaceholder(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return true
	}
	if placeholderRe.MatchString(v) || exampleRe.MatchString(v) || codeExprRe.MatchString(v) {
		return true
	}
	return strings.HasPrefix(v, "/*") || strings.HasPrefix(v, "--") || strings.HasPrefix(v, "#")
}

func hasAlnum(s string) bool {
	for _, r := range s {
		if alnum(r) {
			return true
		}
	}
	return false
}

const envKey = `[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*`

// Rules are applied in order; earlier, more specific rules win.
var Rules = []Rule{
	token("private_key", "Private key",
		`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`, nil, nil, 31),
	token("jwt", "JWT",
		`eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}`, wordDash, wordDash, 8),
	token("anthropic_key", "Anthropic key", `sk-ant-[A-Za-z0-9_-]{20,}`, wordDash, nil, 8),
	token("openai_key", "OpenAI key", `sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}`, wordDash, nil, 8),
	token("aws_access_key", "AWS access key", `(?:AKIA|ASIA|AIDA)[0-9A-Z]{16}`, upperDigit, upperDigit, 4),
	token("github_token", "GitHub token", `gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}`, wordChar, nil, 8),
	token("slack_token", "Slack token", `xox[baprs]-[A-Za-z0-9-]{10,}`, alnumDash, nil, 8),
	token("google_api_key", "Google API key", `AIza[0-9A-Za-z_-]{35}`, wordDash, nil, 8),
	token("stripe_key", "Stripe key", `[sr]k_(?:live|test)_[A-Za-z0-9]{16,}`, wordDash, nil, 8),
	token("tigris_key", "Tigris key", `t(?:id|sec)_[A-Za-z0-9_-]{16,}`, wordDash, nil, 5),
	{
		Name: "auth_header", Label: "Authorization header",
		re:     regexp.MustCompile(`(?i)\b(Authorization\s*:\s*)(?:(Bearer|Basic|Token|Digest)\s+)?([^\s"'\\,;]+)`),
		secret: []int{3},
	},
	{
		Name: "bearer_token", Label: "Bearer token",
		re:     regexp.MustCompile(`(?i)(\bBearer\s+)([A-Za-z0-9._~+/=-]{12,})`),
		secret: []int{2},
	},
	{
		Name: "cookie", Label: "Cookie header",
		re:     regexp.MustCompile(`(?im)\b((?:Set-Cookie|Cookie)\s*:\s*)([^\r\n"']+)`),
		secret: []int{2},
	},
	{
		Name: "url_secret", Label: "URL secret",
		re:     regexp.MustCompile(`(?i)([?&](?:api_key|apikey|token|secret|password|access_token)=)([^&#\s"'\\]+)`),
		secret: []int{2},
	},
	{
		Name: "url_credentials", Label: "URL credentials",
		re:     regexp.MustCompile(`(\b[A-Za-z][A-Za-z0-9+.-]*://)([^/\s:@'"<>\\]+):([^/\s@'"<>\\]+)@`),
		secret: []int{3},
	},
	{
		Name: "env_secret", Label: "Env secret",
		// 1: opening key quote, 2: key, 3: closing key quote, 4: separator,
		// 5/6: double/single-quoted value, 7: bare value.
		re:        regexp.MustCompile(`(["']?)(` + envKey + `)(["']?)(\s*[:=]\s*)(?:"([^"'\\\r\n]*)"|'([^"'\\\r\n]*)'|([^\s"'\\,;}{()\[\]]+))`),
		secret:    []int{5, 6, 7},
		notBefore: envBoundary,
		keep: func(s string, m []int) bool {
			if group(s, m, 1) != group(s, m, 3) {
				return false
			}
			if envSkipKeyRe.MatchString(group(s, m, 2)) {
				return false
			}
			for _, g := range []int{5, 6, 7} {
				if m[2*g] >= 0 {
					return !isPlaceholder(group(s, m, g))
				}
			}
			return false
		},
	},
}

func group(s string, m []int, g int) string {
	if m[2*g] < 0 {
		return ""
	}
	return s[m[2*g]:m[2*g+1]]
}

type rawFinding struct {
	typ, label, snippet string
	detail              bool
}

// apply redacts every match of r in s and returns the result and findings.
func (r Rule) apply(s string) (string, []rawFinding) {
	matches := r.re.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s, nil
	}
	var b strings.Builder
	var found []rawFinding
	last := 0
	for _, m := range matches {
		start, end := m[0], m[1]
		if r.notBefore != nil && start > 0 {
			if prev, _ := utf8.DecodeLastRuneInString(s[:start]); r.notBefore(prev) {
				continue
			}
		}
		if r.notAfter != nil && end < len(s) {
			if next, _ := utf8.DecodeRuneInString(s[end:]); r.notAfter(next) {
				continue
			}
		}
		if r.keep != nil && !r.keep(s, m) {
			continue
		}
		secStart, secEnd := start, end
		for _, g := range r.secret {
			if m[2*g] >= 0 {
				secStart, secEnd = m[2*g], m[2*g+1]
				break
			}
		}
		secret := s[secStart:secEnd]
		if strings.HasPrefix(secret, markerPrefix) {
			continue // already redacted
		}
		// Header/URL/env values that are placeholders or punctuation, e.g.
		// "Bearer <api token>" or "?token=…" in docs, aren't secrets.
		if len(r.secret) > 0 && (isPlaceholder(secret) || !hasAlnum(secret)) {
			continue
		}
		var snippet string
		if len(r.secret) == 0 {
			n := min(r.maskPrefix, (secEnd-secStart)/2)
			for n > 0 && !utf8.RuneStart(s[secStart+n]) {
				n--
			}
			snippet = s[secStart:secStart+n] + "…[REDACTED]"
		} else {
			snippet = strings.TrimSpace(s[start:secStart]) + "…[REDACTED]"
		}
		b.WriteString(s[last:secStart])
		b.WriteString(Marker(r.Name))
		last = secEnd
		found = append(found, rawFinding{r.Name, r.Label, snippet, r.detail})
	}
	if found == nil {
		return s, nil
	}
	b.WriteString(s[last:])
	return b.String(), found
}

// redactString redacts s with our rules in order, then gitleaks' rules, then the
// rules for private details.
func redactString(s string) (string, []rawFinding) {
	var all []rawFinding
	for _, r := range Rules {
		var f []rawFinding
		s, f = r.apply(s)
		all = append(all, f...)
	}
	s, f := redactGitleaks(s)
	all = append(all, f...)
	for _, r := range details {
		s, f = r.apply(s)
		all = append(all, f...)
	}
	return s, all
}

type redactor struct {
	findings []Finding
	personal *personal
}

func (rd *redactor) str(s string, msg int, field string) string {
	if s == "" {
		return s
	}
	out, raw := redactString(s)
	for _, f := range raw {
		rd.findings = append(rd.findings, Finding{Message: msg, Field: field, Type: f.typ, Label: f.label, Snippet: f.snippet, Detail: f.detail})
	}
	return rd.personal.replace(out, msg, field)
}

// Trace returns a redacted deep copy of t and the findings. t is not modified.
// known lists personal details to look for besides those with a known format.
func Trace(t *trace.Trace, known ...Known) (*trace.Trace, []Finding) {
	rd := &redactor{personal: newPersonal(t, known)}
	out := mapStrings(t, rd.str)
	return out, append(rd.findings, rd.personal.findings()...)
}

type stringFunc func(s string, msg int, field string) string

// mapStrings returns a deep copy of t with f applied to every piece of content,
// always in the same order.
func mapStrings(t *trace.Trace, f stringFunc) *trace.Trace {
	out := *t
	out.Title = f(t.Title, 0, "title")
	out.Cwd = f(t.Cwd, 0, "cwd")
	out.Model = f(t.Model, 0, "model")
	out.Messages = make([]trace.Message, len(t.Messages))
	for i, m := range t.Messages {
		n := i + 1
		m.Text = f(m.Text, n, "text")
		if m.Tools != nil {
			tools := make([]trace.Tool, len(m.Tools))
			for j, tool := range m.Tools {
				prefix := fmt.Sprintf("tools[%d]", j)
				tool.Name = f(tool.Name, n, prefix+".name")
				tool.Input = mapValue(tool.Input, f, n, prefix+".input")
				tool.Output = f(tool.Output, n, prefix+".output")
				tools[j] = tool
			}
			m.Tools = tools
		}
		out.Messages[i] = m
	}
	return &out
}

// mapValue applies f to every string inside decoded JSON, including object keys,
// which can be file paths or email addresses.
func mapValue(v any, f stringFunc, msg int, field string) any {
	switch x := v.(type) {
	case string:
		return f(x, msg, field)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = mapValue(item, f, msg, fmt.Sprintf("%s[%d]", field, i))
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for _, k := range slices.Sorted(maps.Keys(x)) {
			key := f(k, msg, field)
			name := key
			for i := 2; ; i++ { // two keys can become the same marker
				if _, taken := out[name]; !taken {
					break
				}
				name = fmt.Sprintf("%s (%d)", key, i)
			}
			out[name] = mapValue(x[k], f, msg, field+"."+key)
		}
		return out
	default:
		return v
	}
}
