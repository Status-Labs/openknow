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

// Marks identify files these commands wrote, so they never touch others.
var (
	skillMark   = []byte("<!-- Installed by `openknow skill install`")
	lessonsMark = []byte("<!-- Installed by `openknow lessons on`")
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
	// Bring the lessons skill up to date too, but only where it's turned on.
	if _, on, err := ownSkills("openknow-lessons", lessonsMark); err == nil {
		if err := writeSkill(on, lessonsMD, out); err != nil {
			return err
		}
	}
	fmt.Fprintln(out, "In a new chat, type /openknow in Claude Code or @openknow in OpenCode, or just ask to share the session.")
	fmt.Fprintln(out, "To have your agent offer to save solved bugs and lessons, run: openknow lessons on")
	loginHint(out)
	return nil
}

func cmdLessons(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("lessons", flag.ContinueOnError)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "on" && pos[0] != "off" {
		return errors.New("usage: openknow lessons on|off")
	}
	paths, existing, err := ownSkills("openknow-lessons", lessonsMark)
	if err != nil {
		return err
	}
	if pos[0] == "on" {
		if err := writeSkill(paths, lessonsMD, out); err != nil {
			return err
		}
		fmt.Fprintln(out, "In new chats, your agent will offer to save solved bugs, breakthroughs and lessons as short notes.")
		fmt.Fprintln(out, "It's told to show you each one and ask before uploading. Turn it off with: openknow lessons off")
		loginHint(out)
		return nil
	}
	for _, p := range existing {
		if err := os.Remove(p); err != nil {
			return err
		}
		os.Remove(filepath.Dir(p)) //nolint:errcheck // only if it's empty
	}
	fmt.Fprintln(out, newStyle(os.Stdout).green("✓"), "Your agent won't offer to save lessons in new chats.")
	return nil
}
