package main

import (
	"bytes"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Status-Labs/openknow/internal/claudecode"
)

// skillMD teaches an agent to share the chat it's in.
//
//go:embed skill/SKILL.md
var skillMD []byte

// lessonsMD teaches an agent to offer to save what a chat taught. It's separate
// because people choose to turn it on.
//
//go:embed skill/lessons/SKILL.md
var lessonsMD []byte

// recallMD teaches an agent to search OpenKnow. It's separate for the same reason.
//
//go:embed skill/recall/SKILL.md
var recallMD []byte

// Marks identify files these commands wrote, so they never touch others.
var (
	skillMark   = []byte("<!-- Installed by `openknow skill install`")
	lessonsMark = []byte("<!-- Installed by `openknow lessons on`")
	recallMark  = []byte("<!-- Installed by `openknow recall on`")
)

// skillPaths returns where a skill goes. Claude Code and OpenCode both read
// ~/.claude/skills, but only Claude Code follows CLAUDE_CONFIG_DIR.
func skillPaths(name string) ([]string, error) {
	paths := []string{filepath.Join(claudecode.Dir(), "skills", name, "SKILL.md")}
	if os.Getenv("CLAUDE_CONFIG_DIR") != "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		paths = append(paths, filepath.Join(home, ".config", "opencode", "skills", name, "SKILL.md"))
	}
	return paths, nil
}

// ownSkills returns where a skill goes and which of those files exist. It fails
// if one of them isn't ours.
func ownSkills(name string, mark []byte) (paths, existing []string, err error) {
	paths, err = skillPaths(name)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range paths {
		old, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if !bytes.Contains(old, mark) {
			return nil, nil, fmt.Errorf("%s is a different skill; move it away first", p)
		}
		existing = append(existing, p)
	}
	return paths, existing, nil
}

func writeSkill(paths []string, data []byte, out io.Writer) error {
	st := newStyle(os.Stdout)
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s Installed %s\n", st.green("✓"), st.dim(p))
	}
	return nil
}

func loginHint(out io.Writer) {
	if cfg, err := loadConfig(); err == nil && cfg.Token == "" {
		fmt.Fprintln(out, newStyle(os.Stdout).yellow("Sign in once before sharing: openknow login https://your-server"))
	}
}

func cmdSkill(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("skill", flag.ContinueOnError)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "install" {
		return errors.New("usage: openknow skill install")
	}
	paths, _, err := ownSkills("openknow", skillMark)
	if err != nil {
		return err
	}
	if err := writeSkill(paths, skillMD, out); err != nil {
		return err
	}
	// Bring the optional skills up to date too, but only where they're turned on.
	for _, s := range []optionalSkill{lessons, recall} {
		if _, on, err := ownSkills(s.name, s.mark); err == nil {
			if err := writeSkill(on, s.data, out); err != nil {
				return err
			}
		}
	}
	fmt.Fprintln(out, "In a new chat, type /openknow in Claude Code or @openknow in OpenCode, or just ask to share the session.")
	fmt.Fprintln(out, "To have your agent offer to save solved bugs and lessons, run: openknow lessons on")
	fmt.Fprintln(out, "To have it search what's already been solved, run: openknow recall on")
	loginHint(out)
	return nil
}

// optionalSkill is a skill that people turn on and off with a command of its own.
type optionalSkill struct {
	command, name string
	mark, data    []byte
	on, off       string // what to say afterwards
}

var (
	lessons = optionalSkill{
		command: "lessons", name: "openknow-lessons", mark: lessonsMark, data: lessonsMD,
		on: "In new chats, your agent will offer to save solved bugs, breakthroughs and lessons as short notes.\n" +
			"It's told to show you each one and ask before uploading. Turn it off with: openknow lessons off",
		off: "Your agent won't offer to save lessons in new chats.",
	}
	recall = optionalSkill{
		command: "recall", name: "openknow-recall", mark: recallMark, data: recallMD,
		on: "In new chats, your agent will search the notes and sessions you can read when it's stuck or on unfamiliar ground.\n" +
			"What it finds becomes part of your chat, so your AI provider sees it too. Turn it off with: openknow recall off",
		off: "Your agent won't search OpenKnow on its own in new chats.",
	}
)

func cmdLessons(args []string, out io.Writer) error { return lessons.toggle(args, out) }
func cmdRecall(args []string, out io.Writer) error  { return recall.toggle(args, out) }

func (s optionalSkill) toggle(args []string, out io.Writer) error {
	pos, err := parseInterspersed(flag.NewFlagSet(s.command, flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "on" && pos[0] != "off" {
		return fmt.Errorf("usage: openknow %s on|off", s.command)
	}
	paths, existing, err := ownSkills(s.name, s.mark)
	if err != nil {
		return err
	}
	if pos[0] == "on" {
		if err := writeSkill(paths, s.data, out); err != nil {
			return err
		}
		fmt.Fprintln(out, s.on)
		loginHint(out)
		return nil
	}
	for _, p := range existing {
		if err := os.Remove(p); err != nil {
			return err
		}
		os.Remove(filepath.Dir(p)) //nolint:errcheck // only if it's empty
	}
	fmt.Fprintln(out, newStyle(os.Stdout).green("✓"), s.off)
	return nil
}
