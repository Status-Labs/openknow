package main

import (
	"strings"
	"testing"

	"github.com/Status-Labs/openknow/internal/api"
)

func TestReadersText(t *testing.T) {
	for _, tc := range []struct {
		team            bool
		grants, invites []string
		want            string
	}{
		{want: "only you"},
		{invites: []string{"b@x.com"}, want: "only you; once they accept and you approve: b@x.com"},
		{grants: []string{"a@x.com"}, invites: []string{"b@x.com", "c@x.com"}, want: "you and a@x.com; once they accept and you approve: b@x.com, c@x.com"},
		{team: true, grants: []string{"a@x.com"}, want: "every member of this server, plus a@x.com"},
	} {
		if got := readersText(tc.team, tc.grants, tc.invites); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestNextStep(t *testing.T) {
	invites := []api.Invite{{Email: "sent@x.com", Emailed: true}, {Email: "failed@x.com"}, {Email: "ready@x.com", Accepted: true, Emailed: true}}
	if got := nextStep("u", []string{"reader@x.com"}, invites); !strings.HasPrefix(got, "Send them the link") {
		t.Errorf("already a reader: %q", got)
	}
	got := nextStep("u", []string{"sent@x.com", "failed@x.com", "ready@x.com"}, invites)
	for _, want := range []string{"Emailed an invitation to sent@x.com.", "Couldn't email failed@x.com.", "openknow grant u ready@x.com --approve"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q isn't in %q", want, got)
		}
	}
}
