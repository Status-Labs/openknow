package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Status-Labs/openknow/internal/redact"
)

// privateNames lists what to replace in everything this computer shares: who's
// using it, and the names they listed with `openknow hide`.
func privateNames() ([]redact.Known, error) {
	listed, err := loadHidden()
	if err != nil {
		// Sharing without the list would leave in exactly what they asked to hide.
		return nil, fmt.Errorf("read your list of private names: %w", err)
	}
	var known []redact.Known
	for _, n := range listed {
		known = append(known, redact.Known{Kind: redact.KindName, Value: n})
	}
	add := func(kind, value string) {
		if value = strings.TrimSpace(value); value != "" {
			known = append(known, redact.Known{Kind: kind, Value: value})
		}
	}
	if u, err := user.Current(); err == nil {
		add(redact.KindUser, u.Username[strings.LastIndexByte(u.Username, '\\')+1:]) // DOMAIN\name on Windows
		name, _, _ := strings.Cut(u.Name, ",")                                       // may be followed by an office and phone number
		add(redact.KindPerson, name)
	}
	if home, err := os.UserHomeDir(); err == nil {
		add(redact.KindUser, filepath.Base(home))
	}
	if out, err := exec.Command("git", "config", "user.name").Output(); err == nil {
		add(redact.KindPerson, string(out))
	}
	if host, err := os.Hostname(); err == nil {
		host, _, _ = strings.Cut(host, ".")
		add(redact.KindHost, host)
	}
	return known, nil
}

func hiddenPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "openknow", "private-names.txt"), nil
}

func loadHidden() ([]string, error) {
	path, err := hiddenPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			names = append(names, line)
		}
	}
	return names, nil
}

// cmdHide edits the list of names to replace. The list never leaves this computer.
func cmdHide(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("hide", flag.ContinueOnError)
	remove := fs.Bool("remove", false, "stop replacing these names")
	names, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	list, err := loadHidden()
	if err != nil {
		return err
	}
	st := newStyle(os.Stdout)
	if len(names) == 0 {
		if *remove {
			return errors.New("usage: openknow hide --remove NAME")
		}
		if len(list) == 0 {
			fmt.Fprintln(out, `No names listed. Add people, customers or projects: openknow hide "Ada Lovelace" Acme`)
			return nil
		}
		for _, n := range list {
			fmt.Fprintln(out, n)
		}
		return nil
	}
	for _, n := range names {
		n = strings.Join(strings.Fields(n), " ")
		i := slices.IndexFunc(list, func(have string) bool { return strings.EqualFold(have, n) })
		switch {
		case *remove && i < 0:
			return fmt.Errorf("%q isn't on the list", n)
		case *remove:
			list = slices.Delete(list, i, i+1)
		case utf8.RuneCountInString(n) < 2 || !strings.ContainsFunc(n, unicode.IsLetter) || strings.ContainsAny(n[:1], "#["):
			return fmt.Errorf("%q is too short or isn't a name", n)
		case i < 0:
			list = append(list, n)
		}
	}
	path, err := hiddenPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	text := "# Names that openknow replaces before sharing, one per line. This file is never uploaded.\n"
	for _, n := range list {
		text += n + "\n"
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s %s will be replaced in what you share from now on.\n", st.green("✓"), plural(len(list), "name"))
	fmt.Fprintln(out, st.dim("The list stays on this computer: "+path))
	return nil
}
