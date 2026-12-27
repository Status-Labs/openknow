package redact

import (
	"strings"
	"testing"

	"github.com/Status-Labs/openknow/internal/trace"
)

var testKnown = []Known{
	{KindPerson, "Ada Lovelace"}, {KindUser, "adalove"}, {KindHost, "analytical"},
	{KindName, "Acme"}, {KindName, "Acme Robotics"}, {KindName, "Zoë"}, {KindName, "address"},
}

func redactText(text string, known ...Known) (string, []Finding) {
	out, f := Trace(&trace.Trace{Messages: []trace.Message{{Text: text}}}, known...)
	return out.Messages[0].Text, f
}

func TestPersonalDetailsAreReplaced(t *testing.T) {
	for in, want := range map[string]string{
		"mail bob@corp.io, Bob@corp.io, eve@corp.io":         "mail [EMAIL_1], [EMAIL_1], [EMAIL_2]",
		`{"out":"\nbob@corp.io\n"}`:                          `{"out":"\n[EMAIL_1]\n"}`,
		"?to=bob%40corp.io&x=1":                              "?to=[EMAIL_1]&x=1",
		"12+bob@users.noreply.github.com":                    "[EMAIL_1]",
		"<bob.o'x@corp.io>.":                                 "<bob.o'[EMAIL_1]>.",
		"card 4539 1488 0343 6467, 4539148803436467":         "card [CARD_1], [CARD_1]",
		"amex 3714-996353-98436":                             "amex [CARD_1]",
		"IBAN GB29 NWBK 6016 1331 9268 19 PLEASE":            "IBAN [IBAN_1] PLEASE",
		"DE89370400440532013000":                             "[IBAN_1]",
		"/home/adalove/x -home-adalove-x adalove@h":          "/home/[USER_1]/x -home-[USER_1]-x [USER_1]@h",
		"\x1b[32madalove\x1b[0m %2Fadalove \\nadalove":       "\x1b[32m[USER_1]\x1b[0m %2F[USER_1] \\n[USER_1]",
		"Ada Lovelace ada.lovelace AdaLovelace ADA_LOVELACE": "[PERSON_1] [PERSON_1] [PERSON_1] [PERSON_1]",
		"Acme Robotics and acme, acme_id":                    "[NAME_1] and [NAME_2], [NAME_2]_id",
		"zoë ZOË":                                            "[NAME_1] [NAME_1]",
		"adalove@analytical:~$":                              "[USER_1]@[HOST_1]:~$",
		"ssh root@93.184.216.34 address":                     "ssh root@[REDACTED:ip_address] [NAME_1]",
		"see [EMAIL_4], then bob@corp.io":                    "see [EMAIL_4], then [EMAIL_5]",
	} {
		got, found := redactText(in, testKnown...)
		if got != want {
			t.Errorf("%q:\n got %q\nwant %q", in, got, want)
		}
		for _, f := range found {
			if !f.Detail || strings.Contains(strings.ToLower(f.Snippet), "bob@") || strings.Contains(f.Snippet, "lace") {
				t.Errorf("finding: %+v", f)
			}
		}
		if again, more := redactText(got, testKnown...); again != got || len(more) > 0 {
			t.Errorf("redacting twice changes %q to %q", got, again)
		}
	}
}

func TestNotPersonal(t *testing.T) {
	for _, s := range []string{
		"alice@example.com bob@mail.example.org x@corp.test", "git@github.com:a/b.git noreply@corp.io", "postgres@localhost", "chacha20-poly1305@openssh.com curve25519-sha256@libssh.org",
		"icon@2x.png pkg@1.2.3 golang.org/x/net@v0.30.0 actions/checkout@v4 @types/node getty@tty1.service",
		"\\n@app.route(", "4242 4242 4242 4242", "4539148803436468", "1767225600000000", "id-4539148803436467", "0.4539148803436467", "4539148803436467.12",
		"a4539148803436467", "GB29NWBK60161331926818", "XX29NWBK60161331926819", "SHA256 AB12CDEF",
		"adaloved xadalove", "Acmeland pharmacme", "Zoëtrope", "analyticals",
	} {
		if got, _ := redactText(s, testKnown...); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
}

func TestShortAndSharedNames(t *testing.T) {
	known := []Known{{KindUser, "sam"}, {KindHost, "box"}, {KindUser, "ubuntu"}, {KindHost, "localhost"}, {KindPerson, "Al"}}
	in := "sam in a box: /home/sam/box sam@box /Users/sam ubuntu@localhost Al"
	want := "sam in a box: /home/[USER_1]/box [USER_1]@[HOST_1] /Users/[USER_1] ubuntu@localhost Al"
	if got, _ := redactText(in, known...); got != want {
		t.Errorf("got %q", got)
	}
}

func TestNumbersAreStableAndCountedOnce(t *testing.T) {
	tr := &trace.Trace{Cwd: "/home/adalove/src", Title: "for bob@corp.io", Messages: []trace.Message{
		{Text: "eve@corp.io adalove", Tools: []trace.Tool{{Input: map[string]any{
			"z": "bob@corp.io", "files": map[string]any{"/home/adalove/b": "zed@corp.io", "/home/adalove/a": "amy@corp.io"},
		}}}},
	}}
	first, found := Trace(tr) // the username comes from the folder
	files := first.Messages[0].Tools[0].Input.(map[string]any)["files"].(map[string]any)
	if first.Title != "for [EMAIL_1]" || first.Cwd != "/home/[USER_1]/src" || first.Messages[0].Text != "[EMAIL_2] [USER_1]" ||
		files["/home/[USER_1]/a"] != "[EMAIL_3]" || files["/home/[USER_1]/b"] != "[EMAIL_4]" {
		t.Errorf("got %+v", first)
	}
	for _, f := range found {
		if f.StandIn == "[USER_1]" && f.Count != 4 || f.StandIn == "[EMAIL_1]" && f.Count != 2 {
			t.Errorf("%+v", f)
		}
	}
	if len(found) != 5 {
		t.Errorf("%d findings, want one for each value", len(found))
	}
	want, _ := first.ContentHash()
	for range 20 {
		again, _ := Trace(tr)
		if got, _ := again.ContentHash(); got != want {
			t.Fatal("the result depends on map order")
		}
	}
	if tr.Title != "for bob@corp.io" {
		t.Error("the original changed")
	}
}
