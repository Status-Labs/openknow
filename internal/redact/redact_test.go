package redact

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Status-Labs/openknow/internal/trace"
)

// Fake secrets, one per rule. None are real credentials. Some are assembled at
// runtime so that repository secret scanners don't flag the fixtures.
var secrets = map[string]string{
	"private_key":     "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\nKUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQ==\n-----END RSA PRIVATE KEY-----",
	"openai_key":      "sk-" + "proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
	"anthropic_key":   "sk-" + "ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
	"aws_access_key":  "AKIA" + "IOSFODNN7EXAMPLE",
	"github_token":    "ghp" + "_" + strings.Repeat("aB3", 12),
	"slack_token":     "xox" + "b-123456789012-abcdefghijklmnop",
	"google_api_key":  "AIza" + "SyA" + strings.Repeat("1", 32),
	"stripe_key":      "sk" + "_test_" + strings.Repeat("Ab1", 8),
	"tigris_key":      "tsec" + "_" + strings.Repeat("Xy9", 10),
	"jwt":             "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
	"bearer_token":    "Bearer abcdefghijklmnopqrstuvwxyz012345",
	"auth_header":     "Authorization: Bearer abcdefghijklmnop1234567890",
	"cookie":          "Cookie: sessionid=abcdef1234567890; theme=dark",
	"url_credentials": "postgresql://appuser:s3cr3tPassw0rd@db.internal:5432/appdb",
	"url_secret":      "https://hooks.example.com/cb?token=tok_abc123XYZ789&mode=test",
	"env_secret":      "DATABASE_PASSWORD=s3cr3t-Horse-Battery-99!",
}

// secretCore is the part of each fixture that must not survive redaction.
func secretCore(name, v string) string {
	switch name {
	case "bearer_token":
		return strings.TrimPrefix(v, "Bearer ")
	case "auth_header":
		return strings.TrimPrefix(v, "Authorization: Bearer ")
	case "cookie":
		return "sessionid=abcdef1234567890"
	case "url_credentials":
		return "s3cr3tPassw0rd"
	case "url_secret":
		return "tok_abc123XYZ789"
	case "env_secret":
		return "s3cr3t-Horse-Battery-99!"
	}
	return v
}

var notSecrets = []string{
	"tokens_input=12345",
	"firstToken=1797454196518",
	"MAX_TOKENS=4096",
	"LOGIN_TOKEN_TTL=900",
	"normal prose mentioning a secret=word",
	"https://example.com:443/regular/path",
	"OPENAI_API_KEY=${OPENAI_API_KEY}",
	"DATABASE_PASSWORD=os.environ['DATABASE_PASSWORD']",
	"API_TOKEN=<your token here>",
	"opencode mcp add context7 --header CONTEXT7_API_KEY=secret",
	"DB_PASSWORD=changeme",
	"export GITHUB_TOKEN=your-token-here",
	"MY_SECRET=xxxx",
	"API routes take `Authorization: Bearer <api token>`, and return JSON",
	"| `GET /auth?token=…` | Shows a sign-in button |",
	"headers like `Authorization:` / `Bearer`, URLs with user:pass",
	"Cookie: <session cookie>",
	"see task-ant-farm and risk-assessment-2026 docs",
	"AKIAIOSFODNN7EXAMPLE1234 is too long to be an AWS key",
}

func traceWith(texts ...string) *trace.Trace {
	t := &trace.Trace{SchemaVersion: 1, Agent: "opencode", SessionID: "ses_test", Title: "Test", Cwd: "/repo"}
	for _, s := range texts {
		t.Messages = append(t.Messages, trace.Message{Role: trace.RoleUser, Text: s})
	}
	return t
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEverySecretIsRedacted(t *testing.T) {
	for name, value := range secrets {
		t.Run(name, func(t *testing.T) {
			in := traceWith("line one\n" + name + ": " + value + "\nline three")
			out, findings := Trace(in)

			text := out.Messages[0].Text
			if strings.Contains(text, secretCore(name, value)) {
				t.Fatalf("secret survived redaction:\n%s", text)
			}
			if !strings.Contains(text, Marker(name)) {
				t.Errorf("missing marker %s in:\n%s", Marker(name), text)
			}
			if !strings.HasPrefix(text, "line one\n") || !strings.HasSuffix(text, "\nline three") {
				t.Errorf("surrounding text changed:\n%s", text)
			}
			found := false
			for _, f := range findings {
				if f.Type == name {
					found = true
				}
				if strings.Contains(f.Snippet, secretCore(name, value)) {
					t.Errorf("snippet leaks the secret: %q", f.Snippet)
				}
				if !strings.HasSuffix(f.Snippet, "…[REDACTED]") || f.Label == "" || f.Message != 1 || f.Field != "text" {
					t.Errorf("malformed finding: %+v", f)
				}
			}
			if !found {
				t.Errorf("no %s finding; got %+v", name, findings)
			}
		})
	}
}

func TestAllSecretsTogether(t *testing.T) {
	var all []string
	for _, v := range secrets {
		all = append(all, v)
	}
	out, findings := Trace(traceWith(strings.Join(all, "\n")))
	s := mustJSON(t, out) + mustJSON(t, findings)
	for name, v := range secrets {
		if strings.Contains(s, secretCore(name, v)) {
			t.Errorf("%s leaked", name)
		}
	}
}

func TestNotSecretsUntouched(t *testing.T) {
	in := traceWith(notSecrets...)
	out, findings := Trace(in)
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	for i, want := range notSecrets {
		if got := out.Messages[i].Text; got != want {
			t.Errorf("changed %q -> %q", want, got)
		}
	}
}

func TestNestedToolInputAndOutput(t *testing.T) {
	gh := "ghp" + "_" + strings.Repeat("Z", 36)
	in := traceWith("ok")
	in.Messages = append(in.Messages, trace.Message{
		Role: trace.RoleAssistant,
		Tools: []trace.Tool{{
			Name: "shell",
			Input: map[string]any{
				"command": []any{"echo", secrets["openai_key"]},
				"env":     map[string]any{"GITHUB_TOKEN": gh},
				"nested":  map[string]any{"url": secrets["url_credentials"]},
				"n":       float64(3),
			},
			Output: secrets["cookie"],
		}},
	})
	out, findings := Trace(in)
	s := mustJSON(t, out)
	for _, leak := range []string{secrets["openai_key"], gh, "s3cr3tPassw0rd", "sessionid=abcdef1234567890"} {
		if strings.Contains(s, leak) {
			t.Errorf("leaked %q", leak)
		}
	}
	input := out.Messages[1].Tools[0].Input.(map[string]any)
	if got := input["command"].([]any)[1]; got != Marker("openai_key") {
		t.Errorf("command arg = %v", got)
	}
	if got := input["env"].(map[string]any)["GITHUB_TOKEN"]; got != Marker("github_token") {
		t.Errorf("token-shape rule should win over env rule; got %v", got)
	}
	if input["n"] != float64(3) {
		t.Errorf("non-string value changed: %v", input["n"])
	}
	fields := map[string]bool{}
	for _, f := range findings {
		if f.Message != 2 {
			t.Errorf("finding on wrong message: %+v", f)
		}
		fields[f.Field] = true
	}
	for _, want := range []string{"tools[0].input.command[1]", "tools[0].input.env.GITHUB_TOKEN", "tools[0].input.nested.url", "tools[0].output"} {
		if !fields[want] {
			t.Errorf("missing finding for %s; got %v", want, fields)
		}
	}
}

func TestQuotedEnvKeepsQuotes(t *testing.T) {
	out, findings := Trace(traceWith("MY_API_KEY=\"abc123secretvalue\"\nOTHER=plain\n\"SERVICE_TOKEN\": 'xyz987value'"))
	want := "MY_API_KEY=\"[REDACTED:env_secret]\"\nOTHER=plain\n\"SERVICE_TOKEN\": '[REDACTED:env_secret]'"
	if got := out.Messages[0].Text; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if len(findings) != 2 || findings[0].Snippet != "MY_API_KEY=\"…[REDACTED]" {
		t.Errorf("findings: %+v", findings)
	}
}

func TestTitleAndSnippets(t *testing.T) {
	in := traceWith("x")
	in.Title = "Debug " + secrets["openai_key"]
	out, findings := Trace(in)
	if out.Title != "Debug "+Marker("openai_key") {
		t.Errorf("title = %q", out.Title)
	}
	if len(findings) != 1 || findings[0].Message != 0 || findings[0].Location() != "title" {
		t.Fatalf("findings: %+v", findings)
	}
	if findings[0].Snippet != "sk-proj-…[REDACTED]" {
		t.Errorf("snippet = %q", findings[0].Snippet)
	}
	_, f := Trace(traceWith(secrets["aws_access_key"]))
	if f[0].Snippet != "AKIA…[REDACTED]" {
		t.Errorf("aws snippet = %q", f[0].Snippet)
	}
}

func TestIdempotent(t *testing.T) {
	var all []string
	for _, v := range secrets {
		all = append(all, v)
	}
	once, _ := Trace(traceWith(strings.Join(all, "\n")))
	twice, findings := Trace(once)
	if len(findings) != 0 {
		t.Fatalf("re-redaction found %d secrets: %+v", len(findings), findings)
	}
	if once.Messages[0].Text != twice.Messages[0].Text {
		t.Error("re-redaction changed the text")
	}
}

func TestInputNotMutated(t *testing.T) {
	in := traceWith(secrets["openai_key"])
	in.Messages[0].Tools = []trace.Tool{{Name: "x", Input: map[string]any{"k": secrets["openai_key"]}}}
	before := mustJSON(t, in)
	Trace(in)
	if mustJSON(t, in) != before {
		t.Error("input trace was mutated")
	}
}

func TestGitleaksCoversOtherProviders(t *testing.T) {
	// Formats our own rules don't know; fake values assembled at runtime.
	cases := map[string]string{
		"gitlab-pat":       "glpat" + "-" + "Xq7Lm2Pz9Rt4Vw8Ky3Nb",
		"npm-access-token": "npm" + "_" + "a8F3kQ9zL2mX7pR4tV6wY1bN5cJ0hD3gS8eU",
	}
	for rule, secret := range cases {
		t.Run(rule, func(t *testing.T) {
			out, findings := Trace(traceWith("token is " + secret + " ok"))
			if strings.Contains(out.Messages[0].Text, secret) {
				t.Fatalf("secret survived: %s", out.Messages[0].Text)
			}
			if len(findings) != 1 || findings[0].Type != rule {
				t.Fatalf("findings: %+v", findings)
			}
			if f := findings[0]; strings.Contains(f.Snippet, secret) || f.Label == "" || strings.HasPrefix(f.Label, "Identified") || strings.HasPrefix(f.Label, "Uncovered") {
				t.Errorf("finding: %+v", f)
			}
			if !strings.Contains(out.Messages[0].Text, Marker(rule)) {
				t.Errorf("missing marker: %s", out.Messages[0].Text)
			}
		})
	}
}

func TestLabels(t *testing.T) {
	if got := Label("openai_key"); got != "OpenAI key" {
		t.Errorf("own rule label = %q", got)
	}
	if got := Label("gitlab-pat"); got != "GitLab Personal Access Token" {
		t.Errorf("gitleaks label = %q", got)
	}
	if got := Label("nope"); got != "secret" {
		t.Errorf("unknown label = %q", got)
	}
}
