package redact

import (
	"net/netip"
	"regexp"
	"strings"
)

// Details aren't secrets, but they say where someone's machines are and which
// keys they use. They're removed like secrets. The difference is on the server,
// which removes any it finds instead of refusing the upload, because older CLIs
// don't know about them. They run last, on text without secrets.
var details = []Rule{
	{
		Name: "ip_address", Label: "IP address", detail: true,
		re:         regexp.MustCompile(`[0-9]{1,3}(?:\.[0-9]{1,3}){3}`),
		keep:       publicAddr,
		maskPrefix: 3,
	},
	{
		Name: "ip_address", Label: "IP address", detail: true,
		re:         regexp.MustCompile(`[0-9A-Fa-f]{1,4}(?::{1,2}[0-9A-Fa-f]{1,4}){1,7}(?:::)?`),
		keep:       publicAddr,
		maskPrefix: 4,
	},
	{
		Name: "public_key", Label: "Public key", detail: true,
		re:         regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PUBLIC KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PUBLIC KEY(?: BLOCK)?-----`),
		maskPrefix: 26,
	},
	{
		// The key in "ssh-ed25519 AAAAC3Nza… comment", with or without its type.
		Name: "public_key", Label: "Public key", detail: true,
		re:   regexp.MustCompile(`AAAA[BCEGI][0-9A-Za-z+/]{40,}={0,3}`),
		keep: startsWord, maskPrefix: 4,
	},
	{
		Name: "public_key", Label: "Public key", detail: true, // age, including post-quantum (age1pq1…) and plugin keys
		re:   regexp.MustCompile(`age1(?:[a-z0-9]{1,20}1)?[02-9ac-hj-np-z]{58,}`),
		keep: startsWord, notAfter: alnum, maskPrefix: 4,
	},
	{
		Name: "public_key", Label: "Public key", detail: true, // WireGuard and others
		re:     regexp.MustCompile(`(?i)(\bpub(?:lic)?[_-]?key["']?\s*[=:]\s*["']?)([A-Za-z0-9+/]{43}=)`),
		secret: []int{2},
	},
	{
		Name: "key_fingerprint", Label: "Key fingerprint", detail: true,
		re:     regexp.MustCompile(`(\bSHA256:)([A-Za-z0-9+/]{43})`),
		secret: []int{2}, notAfter: alnum,
	},
	{
		Name: "key_fingerprint", Label: "Key fingerprint", detail: true,
		re:     regexp.MustCompile(`(?i)(\bMD5:|\bfingerprint(?: is)?[:= ]+)((?:[0-9a-f]{2}:){15}[0-9a-f]{2}|[0-9a-f]{40})`),
		secret: []int{2}, notAfter: alnum,
	},
}

// startsWord reports whether the match isn't the tail of a longer word. The n in
// an escaped newline, common in logged JSON, doesn't count as part of a word.
func startsWord(s string, m []int) bool {
	i := m[0]
	if i == 0 || !wordChar(rune(s[i-1])) {
		return true
	}
	return i > 1 && s[i-2] == '\\' && strings.IndexByte("nrt", s[i-1]) >= 0
}

// Addresses that say nothing about anyone: public DNS servers.
var sharedAddrs = map[string]bool{
	"1.1.1.1": true, "1.0.0.1": true, "8.8.8.8": true, "8.8.4.4": true, "9.9.9.9": true,
	"2606:4700:4700::1111": true, "2606:4700:4700::1001": true, "2001:4860:4860::8888": true, "2001:4860:4860::8844": true,
}

// Ranges with no public hosts, besides those netip knows about: this network,
// carrier NAT and Tailscale, documentation, benchmarks, and netmasks.
var reservedNets = func() (out []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

var globalIPv6 = netip.MustParsePrefix("2000::/3")

// publicAddr keeps only matches that are an address on the public internet.
func publicAddr(s string, m []int) bool {
	text, rest := s[m[0]:m[1]], s[m[1]:]
	// Part of a longer number or word, such as a five-part version.
	if !startsWord(s, m) || m[0] > 1 && s[m[0]-1] == '.' && s[m[0]-2] >= '0' && s[m[0]-2] <= '9' ||
		rest != "" && wordChar(rune(rest[0])) ||
		len(rest) > 1 && rest[0] == '.' && rest[1] >= '0' && rest[1] <= '9' {
		return false
	}
	a, err := netip.ParseAddr(text)
	if err != nil || sharedAddrs[a.String()] || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	if a.Is4() && strings.HasSuffix(text, ".0.0.0") { // a browser version, such as Chrome/143.0.0.0
		return false
	}
	// Outside this range it's more likely code, such as a::b.
	if a.Is6() && !globalIPv6.Contains(a) {
		return false
	}
	for _, p := range reservedNets {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
