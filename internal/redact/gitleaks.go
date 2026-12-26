package redact

import (
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/rs/zerolog"
	"github.com/zricethezav/gitleaks/v8/detect"
	"github.com/zricethezav/gitleaks/v8/logging"
)

// Gitleaks (https://github.com/gitleaks/gitleaks, MIT) runs after our own
// rules as a broad net: its default config has a couple of hundred provider
// rules. Our rules run first because they give friendlier labels and handle
// placeholders in env/header/URL values.
//
// Detector.DetectString doesn't accumulate state, so one detector is shared.
// Gitleaks uses Go's RE2-based regexp by default, so scanning stays linear.

var gitleaks = sync.OnceValues(func() (*detect.Detector, error) {
	logging.Logger = zerolog.Nop() // gitleaks logs to stderr by default
	d, err := detect.NewDetectorDefaultConfig()
	if err != nil {
		return nil, err
	}
	d.MaxDecodeDepth = 0 // findings must be literal substrings we can replace
	return d, nil
})

// minGitleaksSecret avoids replacing short, common substrings everywhere.
const minGitleaksSecret = 8

func redactGitleaks(s string) (string, []rawFinding) {
	d, err := gitleaks()
	if err != nil {
		// The embedded default config always parses; treat failure as fatal
		// rather than silently skipping a safety layer.
		panic("redact: load gitleaks rules: " + err.Error())
	}
	var found []rawFinding
	for _, f := range d.DetectString(s) {
		secret := f.Secret
		if len(secret) < minGitleaksSecret || strings.Contains(secret, markerPrefix) ||
			isPlaceholder(secret) || !strings.Contains(s, secret) {
			continue
		}
		s = strings.ReplaceAll(s, secret, Marker(f.RuleID))
		found = append(found, rawFinding{typ: f.RuleID, label: describe(f.RuleID, f.Description), snippet: gitleaksSnippet(f.Match, secret)})
	}
	return s, found
}

// gitleaksSnippet shows what came before the secret in the match (e.g. the key
// name), or a short prefix of the secret.
func gitleaksSnippet(match, secret string) string {
	if i := strings.Index(match, secret); i > 0 {
		prefix := strings.TrimSpace(match[:i])
		if r := []rune(prefix); len(r) > 40 {
			prefix = "…" + string(r[len(r)-40:])
		}
		if prefix != "" {
			return prefix + "…[REDACTED]"
		}
	}
	n := min(4, len(secret)/4)
	return secret[:n] + "…[REDACTED]"
}

var (
	descVerbRe = regexp.MustCompile(`^(?i:\w+ed)\s+(?:an?\s+|the\s+)?`)
	labelCache sync.Map
)

// describe turns a gitleaks description like "Identified a GitLab Personal
// Access Token, risking unauthorized access..." into "GitLab Personal Access
// Token".
func describe(ruleID, desc string) string {
	if v, ok := labelCache.Load(ruleID); ok {
		return v.(string)
	}
	label := descVerbRe.ReplaceAllString(strings.TrimSpace(desc), "")
	for _, cut := range []string{",", ";", " potentially", " which", " that", " risking", " exposing", "."} {
		if i := strings.Index(label, cut); i > 0 {
			label = label[:i]
		}
	}
	label = strings.TrimSpace(label)
	if label == "" {
		label = strings.ReplaceAll(ruleID, "-", " ")
	}
	labelCache.Store(ruleID, label)
	return label
}

// Label returns a human label for a redaction marker name: one of our rules
// or a gitleaks rule ID.
func Label(name string) string {
	for _, r := range slices.Concat(Rules, details) {
		if r.Name == name {
			return r.Label
		}
	}
	if d, err := gitleaks(); err == nil {
		if r, ok := d.Config.Rules[name]; ok {
			return describe(name, r.Description)
		}
	}
	return "secret"
}
