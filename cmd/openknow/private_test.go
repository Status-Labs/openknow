package main

import (
	"bytes"
	"os"
	"slices"
	"testing"

	"github.com/Status-Labs/openknow/internal/redact"
)

func TestHide(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	run := func(args ...string) error { return cmdHide(args, &bytes.Buffer{}) }
	if err := run("Ada  Lovelace", "Acme", "acme"); err != nil {
		t.Fatal(err)
	}
	if got, err := loadHidden(); err != nil || !slices.Equal(got, []string{"Ada Lovelace", "Acme"}) {
		t.Fatal(got, err)
	}
	if err := run("--remove", "ACME"); err != nil {
		t.Fatal(err)
	}
	if run("--remove", "nobody") == nil || run("x") == nil || run("42") == nil {
		t.Error("accepted a bad name")
	}
	known, err := privateNames()
	if err != nil || !slices.Contains(known, redact.Known{Kind: redact.KindName, Value: "Ada Lovelace"}) {
		t.Error(known, err)
	}
	path, _ := hiddenPath()
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Error("the list isn't private", err)
	}
	// If the list can't be read, sharing must stop.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := privateNames(); err == nil {
		t.Error("an unreadable list was ignored")
	}
}
