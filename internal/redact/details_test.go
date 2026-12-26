package redact

import (
	"strings"
	"testing"
)

const (
	ed25519Key = "AAAAC3NzaC1lZDI1NTE5AAAAIAbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfG"
	sha256Fp   = "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE"
)

func TestDetailsAreRedacted(t *testing.T) {
	age := "age1" + strings.Repeat("qpzry9x8", 8)[:58]
	for in, want := range map[string]string{
		"ssh root@93.184.216.34":                                     "ssh root@[REDACTED:ip_address]",
		"http://93.184.216.34:8080/x":                                "http://[REDACTED:ip_address]:8080/x",
		"</dev/tcp/93.184.216.34/22":                                 "</dev/tcp/[REDACTED:ip_address]/22",
		"from 93.184.216.34.":                                        "from [REDACTED:ip_address].",
		"93.184.216.0/24, 93.184.216.34":                             "[REDACTED:ip_address]/24, [REDACTED:ip_address]",
		`{"out":"a\n93.184.216.34 b"}`:                               `{"out":"a\n[REDACTED:ip_address] b"}`,
		"::ffff:93.184.216.34":                                       "::ffff:[REDACTED:ip_address]",
		"addr 2a03:2880:f12f:83:face:b00c:0:25de/64":                 "addr [REDACTED:ip_address]/64",
		"[2a03:2880::25de]:443":                                      "[[REDACTED:ip_address]]:443",
		"route 2a03:2880::/32":                                       "route [REDACTED:ip_address]/32",
		"ssh-ed25519 " + ed25519Key + " me":                          "ssh-ed25519 [REDACTED:public_key] me",
		"-----BEGIN PUBLIC KEY-----\nMCow\n-----END PUBLIC KEY-----": "[REDACTED:public_key]",
		"-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----": "[REDACTED:public_key]",
		"recipient " + age: "recipient [REDACTED:public_key]",
		"age: age1pq1" + strings.Repeat("qpzry9x8", 240) + "\n":  "age: [REDACTED:public_key]\n",
		"PublicKey = " + strings.Repeat("aB3+", 10) + "xyz=":     "PublicKey = [REDACTED:public_key]",
		"ED25519 key fingerprint is " + sha256Fp + ".":           "ED25519 key fingerprint is SHA256:[REDACTED:key_fingerprint].",
		"GPG key with fingerprint " + strings.Repeat("ab12", 10): "GPG key with fingerprint [REDACTED:key_fingerprint]",
		"MD5:" + strings.Repeat("ab:", 15) + "cd":                "MD5:[REDACTED:key_fingerprint]",
	} {
		got, found := redactString(in)
		if got != want {
			t.Errorf("%q:\n got %q\nwant %q", in, got, want)
		}
		for _, f := range found {
			if !f.detail {
				t.Errorf("%q counts as a secret (%s)", in, f.typ)
			}
			if strings.Contains(f.snippet, "184.216") || strings.Contains(f.snippet, "2880") {
				t.Errorf("snippet gives it away: %q", f.snippet)
			}
		}
		if again, more := redactString(got); again != got || len(more) > 0 {
			t.Errorf("redacting twice changes %q to %q", got, again)
		}
	}
}

func TestNotDetails(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1:5432 0.0.0.0 10.5.0.2 192.168.1.232 172.20.10.4 169.254.1.1 100.100.1.2 255.255.255.0",
		"203.0.113.10 198.51.100.7 192.0.2.1 2001:db8::1", // documentation
		"1.1.1.1 8.8.8.8 2606:4700:4700::1111",
		"Chrome/143.0.0.0 Safari/537.36", "v93.184.216.34", "1.93.184.216.34", "93.184.216.34.5", "300.1.2.3", "26.11.20261220",
		"at 12:34:56", "::1 fe80::1 fd00::1", "a::b dead::beef 2::3x std::fs", "00:1a:2b:3c:4d:5e",
		"commit " + strings.Repeat("ab12", 10), "sha256-" + strings.Repeat("aB3+", 10) + "xyz=", "sha256:" + strings.Repeat("ab12", 16),
		"data:image/png;base64,iVBOR" + ed25519Key,
	} {
		if got, _ := redactString(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
}
