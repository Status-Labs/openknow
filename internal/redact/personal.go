package redact

import (
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Status-Labs/openknow/internal/trace"
)

// Personal details are replaced with numbered stand-ins such as [EMAIL_1]. The
// same value gets the same number throughout a trace, so readers can still follow
// who's who. Emails, card numbers and IBANs are found by their format. Names can't
// be, so those are found only if someone says what to look for (Known).

// Known is a value to look for, such as the user's name.
type Known struct {
	Kind  string // KindPerson, KindUser, KindHost or KindName
	Value string
}

// Kinds of personal details. In capitals, they're the names of the stand-ins.
const (
	KindEmail  = "email"
	KindCard   = "card"
	KindIBAN   = "iban"
	KindPerson = "person"
	KindUser   = "user"
	KindHost   = "host"
	KindName   = "name"
)

var kindLabels = map[string]string{
	KindEmail:  "Email address",
	KindCard:   "Card number",
	KindIBAN:   "Bank account number",
	KindPerson: "Person",
	KindUser:   "Username",
	KindHost:   "Computer name",
	KindName:   "Private name",
}

// StandInLabel describes a stand-in such as [EMAIL_1] to readers.
func StandInLabel(standIn string) string {
	m := trace.StandInRe.FindStringSubmatch(standIn)
	if m == nil {
		return ""
	}
	return kindLabels[strings.ToLower(m[1])] + " " + m[2]
}

// Account and computer names that many people share. They identify nobody.
var genericNames = func() map[string]bool {
	out := map[string]bool{}
	for _, n := range strings.Fields(`user users username root admin administrator ubuntu debian fedora nixos arch linux
		runner node agent claude openknow vscode codespace codespaces ec2-user centos vagrant docker guest shared public
		default home app apps dev developer test tester work build builder ci git github deploy server client web www
		localhost localhost.localdomain local host hostname desktop laptop macbook macbook-pro macbook-air mac pc computer`) {
		out[n] = true
	}
	return out
}()

// A shorter username or computer name is too likely to also be an ordinary word.
// It's replaced only where it's clearly a name: in a home folder or around an @.
const minPlainName = 5

type knownValue struct {
	kind, value string
	narrow      bool // only in a home folder or around an @
}

// personal finds and numbers the personal details of one trace.
type personal struct {
	known   map[string]knownValue // by normalized value
	re      *regexp.Regexp        // matches any known value, then a character that can't continue it
	numbers map[string]int        // kind and normalized value to number
	next    map[string]int        // kind to the last number used
	found   map[string]*Finding   // by stand-in
	order   []string
}

var homeRe = regexp.MustCompile(`^(?:(?:/var)?/home/|/Users/|[A-Za-z]:[\\/]Users[\\/])([^/\\]+)`)

func newPersonal(t *trace.Trace, known []Known) *personal {
	p := &personal{known: map[string]knownValue{}, numbers: map[string]int{}, next: map[string]int{}, found: map[string]*Finding{}}
	// The session's folder usually names its user, which also covers traces from
	// CLIs that don't say.
	if m := homeRe.FindStringSubmatch(t.Cwd); m != nil {
		known = append(slices.Clone(known), Known{KindUser, m[1]})
	}
	var alts []string
	values := make([]Known, 0, len(known))
	for _, k := range known {
		k.Value = strings.TrimSpace(k.Value)
		if normalize(k.Value) == "" || strings.HasPrefix(k.Value, "[") {
			continue
		}
		values = append(values, k)
	}
	// Longest first, so that "Acme Robotics" wins over "Acme".
	slices.SortStableFunc(values, func(a, b Known) int { return len(b.Value) - len(a.Value) })
	for _, k := range values {
		norm := normalize(k.Value)
		if _, dup := p.known[norm]; dup {
			continue
		}
		v := knownValue{kind: k.Kind, value: k.Value}
		// Listed names are taken as given. The rest are guesses at what identifies someone.
		if k.Kind != KindName {
			if genericNames[strings.ToLower(k.Value)] {
				continue
			}
			v.narrow = utf8.RuneCountInString(k.Value) < minPlainName
			if v.narrow && k.Kind == KindPerson {
				continue
			}
		}
		p.known[norm] = v
		alts = append(alts, namePattern(k.Value))
	}
	if len(alts) > 0 {
		p.re = regexp.MustCompile(`(?i)(` + strings.Join(alts, "|") + `)(?:[^\p{L}\p{N}]|$)`)
	}
	p.skipUsed(t)
	return p
}

// skipUsed starts numbering after any stand-ins the text already has.
func (p *personal) skipUsed(t *trace.Trace) {
	note := func(s string) string {
		for _, m := range trace.StandInRe.FindAllStringSubmatch(s, -1) {
			if n, err := strconv.Atoi(m[2]); err == nil {
				kind := strings.ToLower(m[1])
				p.next[kind] = max(p.next[kind], n)
			}
		}
		return s
	}
	mapStrings(t, func(s string, _ int, _ string) string { return note(s) })
}

func isNameSep(r rune) bool { return unicode.IsSpace(r) || r == '.' || r == '_' || r == '-' }

// namePattern matches a name however its words are joined: "Ada Lovelace" also
// matches ada.lovelace, ada_lovelace and AdaLovelace.
func namePattern(name string) string {
	words := strings.FieldsFunc(name, isNameSep)
	for i, w := range words {
		words[i] = regexp.QuoteMeta(w)
	}
	return strings.Join(words, `[\s._-]{0,3}`)
}

func normalize(s string) string {
	return strings.Map(func(r rune) rune {
		if isNameSep(r) {
			return -1
		}
		// Folds like (?i) does, so anything the pattern matches is found again.
		low := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			low = min(low, f)
		}
		return low
	}, s)
}

// standIn returns the replacement for value and records that it was used.
func (p *personal) standIn(kind, value string, msg int, field string) string {
	key := kind + "\x00" + normalize(value)
	if kind == KindEmail {
		key = kind + "\x00" + strings.ToLower(value)
	}
	n := p.numbers[key]
	if n == 0 {
		p.next[kind]++
		n = p.next[kind]
		p.numbers[key] = n
	}
	s := fmt.Sprintf("[%s_%d]", strings.ToUpper(kind), n)
	f := p.found[s]
	if f == nil {
		f = &Finding{Message: msg, Field: field, Type: kind, Label: kindLabels[kind], Snippet: maskValue(kind, value) + " → " + s, Detail: true, StandIn: s}
		p.found[s] = f
		p.order = append(p.order, s)
	}
	f.Count++
	return s
}

// maskValue shows enough of a value to recognize it if you already know it.
func maskValue(kind, value string) string {
	if kind == KindCard || kind == KindIBAN {
		return "…" + value[len(value)-2:]
	}
	r := []rune(value)
	return string(r[:min(2, len(r)/2)]) + "…"
}

func (p *personal) findings() []Finding {
	var out []Finding
	for _, s := range p.order {
		out = append(out, *p.found[s])
	}
	return out
}

var markRe = regexp.MustCompile(`\[REDACTED[^\]]*\]|` + trace.StandInRe.String())

func (p *personal) replace(s string, msg int, field string) string {
	s = p.formats(s, msg, field)
	if p.re == nil {
		return s
	}
	// Leave markers alone, even if someone lists a name like "address".
	var b strings.Builder
	last := 0
	for _, m := range markRe.FindAllStringIndex(s, -1) {
		p.names(&b, s, last, m[0], msg, field)
		b.WriteString(s[m[0]:m[1]])
		last = m[1]
	}
	p.names(&b, s, last, len(s), msg, field)
	return b.String()
}

// names writes s[from:to] to b with the known values replaced.
func (p *personal) names(b *strings.Builder, s string, from, to int, msg int, field string) {
	last := from
	for pos := from; pos < to; {
		m := p.re.FindStringSubmatchIndex(s[pos:to])
		if m == nil {
			break
		}
		start, end := pos+m[2], pos+m[3]
		v, ok := p.known[normalize(s[start:end])]
		if !ok || !startsName(s, start) || v.narrow && !clearlyName(s, start, end, v.kind) {
			_, n := utf8.DecodeRuneInString(s[start:])
			pos = start + n
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(p.standIn(v.kind, v.value, msg, field))
		last, pos = end, end
	}
	b.WriteString(s[last:to])
}

// Text that ends in a letter or digit but isn't part of the word after it: an
// escaped newline, a terminal color code, or a percent-encoded character.
var joinerRe = regexp.MustCompile(`(?:\\[nrt]|\[[0-9;]*m|%[0-9A-Fa-f]{2})$`)

func afterJoiner(s string, i int) bool { return joinerRe.MatchString(s[max(0, i-16):i]) }

func startsName(s string, i int) bool {
	r, _ := utf8.DecodeLastRuneInString(s[:i])
	return i == 0 || !unicode.IsLetter(r) && !unicode.IsDigit(r) || afterJoiner(s, i)
}

var homeBeforeRe = regexp.MustCompile(`(?i)(?:[/\\-]home[/\\-]|[/\\-]users[/\\-]{1,2})$`)

func clearlyName(s string, start, end int, kind string) bool {
	if kind == KindHost {
		return start > 0 && s[start-1] == '@'
	}
	return end < len(s) && s[end] == '@' || homeBeforeRe.MatchString(s[max(0, start-8):start])
}

var (
	emailRe = regexp.MustCompile(`([A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9_+-])?)(?:@|%40)((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24}))`)
	// Domains reserved for examples or used in SSH algorithm names, and names that aren't domains.
	exampleHostRe = regexp.MustCompile(`(?i)(?:^|\.)(?:example\.(?:com|net|org)|example|test|invalid|localhost|local|internal|lan|openssh\.com|libssh\.org)$`)
	notDomainRe   = regexp.MustCompile(`(?i)^v?[0-9]+(?:\.[0-9]+)*[.-]|\.(?:png|jpe?g|gif|svg|webp|ico|js|mjs|cjs|ts|tsx|jsx|css|scss|json|ya?ml|toml|txt|html|zip|gz|service|socket|timer|slice|target|mount|scope)$`)
	// Mailboxes that belong to software.
	softwareMailRe = regexp.MustCompile(`(?i)^(?:git|hg|noreply|no-reply|donotreply|do-not-reply)$`)

	cardRe = regexp.MustCompile(`[2-6][0-9]{3}(?:[0-9]{12}|( |-)[0-9]{4}( |-)[0-9]{4}( |-)[0-9]{4})|3[47][0-9]{2}(?:[0-9]{11}|( |-)[0-9]{6}( |-)[0-9]{5})`)
	ibanRe = regexp.MustCompile(`[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30}`)
)

// formats replaces the values that can be recognized by their format.
func (p *personal) formats(s string, msg int, field string) string {
	if strings.Contains(s, "@") || strings.Contains(s, "%40") {
		s = replaceSpans(s, emailRe, func(m []int) (int, int, bool) {
			start, end := m[0], m[1]
			// In "\nada@…" the n belongs to the newline.
			if start > 0 && s[start-1] == '\\' && strings.IndexByte("nrt", s[start]) >= 0 {
				start++
			}
			// Likewise %20 in a link.
			if start > 0 && s[start-1] == '%' && m[3]-start > 2 {
				start += 2
			}
			if start >= m[3] {
				return 0, 0, false
			}
			local, host := s[start:m[3]], s[m[4]:m[5]]
			if softwareMailRe.MatchString(local) || exampleHostRe.MatchString(host) || notDomainRe.MatchString(host) ||
				end < len(s) && wordChar(rune(s[end])) {
				return 0, 0, false
			}
			return start, end, true
		}, func(v string) string {
			return p.standIn(KindEmail, strings.Replace(v, "%40", "@", 1), msg, field)
		})
	}
	s = replaceSpans(s, cardRe, func(m []int) (int, int, bool) {
		return m[0], m[1], standsAlone(s, m[0], m[1]) && isCard(s[m[0]:m[1]])
	}, func(v string) string { return p.standIn(KindCard, v, msg, field) })
	return replaceSpans(s, ibanRe, func(m []int) (int, int, bool) {
		end := ibanEnd(s, m[0], m[1])
		return m[0], end, end > 0 && standsAlone(s, m[0], end)
	}, func(v string) string { return p.standIn(KindIBAN, v, msg, field) })
}

// replaceSpans replaces the part of each match that span accepts.
func replaceSpans(s string, re *regexp.Regexp, span func(m []int) (start, end int, ok bool), with func(string) string) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		start, end, ok := span(m)
		if !ok {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(with(s[start:end]))
		last = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// standsAlone reports whether s[start:end] isn't part of a longer number or ID.
func standsAlone(s string, start, end int) bool {
	part := func(c byte) bool { return wordDash(rune(c)) }
	if start > 0 && (part(s[start-1]) && !afterJoiner(s, start) || s[start-1] == '.' && start > 1 && part(s[start-2])) {
		return false
	}
	return end == len(s) || !part(s[end]) && (s[end] != '.' || end+1 == len(s) || !part(s[end+1]))
}

// Numbers that payment companies publish for testing.
var testCards = map[string]bool{
	"4242424242424242": true, "4111111111111111": true, "4000056655665556": true, "4012888888881881": true,
	"4000000000000002": true, "4000000000009995": true, "4000002500003155": true, "4000000000003220": true,
	"5555555555554444": true, "2223003122003222": true, "5200828282828210": true, "5105105105105100": true,
	"378282246310005": true, "371449635398431": true, "6011111111111117": true, "6011000990139424": true,
	"3566002020360505": true, "3056930009020004": true,
}

func isCard(text string) bool {
	d := strings.NewReplacer(" ", "", "-", "").Replace(text)
	if testCards[d] {
		return false
	}
	six, _ := strconv.Atoi(d[:6])
	two, four := six/10000, six/100
	switch {
	case len(d) == 15: // American Express
	case d[0] == '4', two >= 51 && two <= 55, four >= 2221 && four <= 2720: // Visa, Mastercard
	case four == 6011, two == 65, four >= 6440 && four <= 6499, four >= 3528 && four <= 3589: // Discover, JCB
	default:
		return false
	}
	sum, same := 0, true
	for i := range len(d) {
		n := int(d[len(d)-1-i] - '0')
		if i%2 == 1 {
			if n *= 2; n > 9 {
				n -= 9
			}
		}
		sum += n
		same = same && d[i] == d[0]
	}
	return sum%10 == 0 && !same
}

// IBAN lengths by country.
var ibanLen = func() map[string]int {
	out := map[string]int{}
	for _, f := range strings.Fields(`AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DK18
		DO28 EE20 EG29 ES24 FI18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HR21 HU28 IE22 IL23 IQ23 IS26 IT27 JO30 KW30 KZ20
		LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 MD24 ME22 MK19 MR27 MT31 MU30 NL18 NO15 PK24 PL28 PS29 PT25 QA29 RO24 RS22
		SA24 SC31 SE24 SI19 SK24 SM27 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20`) {
		out[f[:2]], _ = strconv.Atoi(f[2:])
	}
	return out
}()

// ibanEnd returns where the IBAN starting at start ends, or 0 if it isn't one.
// The match can run into the text after it, so the country decides the length.
func ibanEnd(s string, start, limit int) int {
	want := ibanLen[s[start:start+2]]
	if want == 0 {
		return 0
	}
	var chars []byte
	end := start
	for ; end < limit && len(chars) < want; end++ {
		if s[end] != ' ' {
			chars = append(chars, s[end])
		}
	}
	if len(chars) < want {
		return 0
	}
	var digits strings.Builder
	for _, c := range append(slices.Clone(chars[4:]), chars[:4]...) {
		if c >= 'A' {
			digits.WriteString(strconv.Itoa(int(c-'A') + 10))
		} else {
			digits.WriteByte(c)
		}
	}
	n, ok := new(big.Int).SetString(digits.String(), 10)
	if !ok || n.Mod(n, big.NewInt(97)).Int64() != 1 {
		return 0
	}
	return end
}
