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

// skillMark identifies files this command wrote, so it never replaces others.
var skillMark = []byte("<!-- Installed by `openknow skill install`")

// skillPaths returns where to install. Claude Code and OpenCode both read
// ~/.claude/skills, but only Claude Code follows CLAUDE_CONFIG_DIR.
func skillPaths() ([]string, error) {
	paths := []string{filepath.Join(claudecode.Dir(), "skills", "openknow", "SKILL.md")}
	if os.Getenv("CLAUDE_CONFIG_DIR") != "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		paths = append(paths, filepath.Join(home, ".config", "opencode", "skills", "openknow", "SKILL.md"))
	}
	return paths, nil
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
	paths, err := skillPaths()
	if err != nil {
		return err
	}
	for _, p := range paths {
		old, err := os.ReadFile(p)
		if err == nil && !bytes.Contains(old, skillMark) {
			return fmt.Errorf("%s is a different skill; move it away first", p)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	st := newStyle(os.Stdout)
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, skillMD, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s Installed %s\n", st.green("✓"), st.dim(p))
	}
	fmt.Fprintln(out, "In a new chat, type /openknow in Claude Code or @openknow in OpenCode, or just ask to share the session.")
	if cfg, err := loadConfig(); err == nil && cfg.Token == "" {
		fmt.Fprintln(out, st.yellow("Sign in once before sharing: openknow login https://your-server"))
	}
	return nil
}
