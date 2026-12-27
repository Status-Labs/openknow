# OpenKnow

Share coding-agent sessions privately. `openknow` redacts a local Claude Code or OpenCode
session and uploads it to a small Go server (`openknow-server`) that you host yourself. The server
keeps it on local disk or in any S3-compatible bucket, and tracks it in Postgres. A
friend signs in with a magic email link to read it. Uploads are private until you share
them, and nothing is ever public.

**Status:** early but working: private sharing, roles, bots, grants, unshare and
revisions, search and notes. It reads Claude Code and OpenCode sessions.

**Using it:** every server has a guide at `/docs`, e.g. <https://openknow.dev/docs>. It covers
installing the CLI, which is on the [releases page](https://github.com/Status-Labs/openknow/releases/latest).

**Hosting it:** see [`docs/self-hosting.md`](docs/self-hosting.md). **Querying it** with DuckDB and
DuckLake: see [`docs/analytics.md`](docs/analytics.md).

## Develop

```bash
nix develop                # go, gopls, golangci-lint, sqlite, psql, caddy (or: direnv allow)
go test ./...
golangci-lint run ./...
go build -o bin/openknow ./cmd/openknow
```

## Run locally

```bash
nix develop
docker compose up -d --wait           # Postgres on 127.0.0.1:5433
cp .env.example .env                  # stores traces in ./state; S3 is optional
go build -o bin/ ./cmd/...

./bin/openknow-server user add you@example.com --role admin
./bin/openknow-server                               # http://localhost:8484
```

Locally there's no SMTP, so sign-in links are printed to the server log instead of
emailed. Open http://localhost:8484, request a link for your address, and open the
logged link. Then go to **API tokens**, create one, and:

```bash
./bin/openknow login http://localhost:8484          # paste the token
./bin/openknow share --to friend@example.com        # newest session in this directory
```

Your friend opens the link and signs in with their email. Everyone without access gets
a 404.

### Who can see what

| Role | Sees | Can share |
|---|---|---|
| `admin` | the same as member | yes; can also unshare anyone's trace |
| `member` | their own traces, those granted to them, and those shared with `--team` | yes |
| `guest` | only traces granted to them with `--to` or `grant` | no |

A new trace is private to its owner. `--to EMAIL` invites people, who can read it once they accept and the owner approves (a bot's readers skip this), and `--team` adds every member and
admin. Bots can't sign in, so theirs go to the team unless `--to` says otherwise. The rule is
`visibleTo` in `internal/server/db.go`. Whoever can read the bucket or the database can read
everything.

People who sign in for the first time become guests. Make someone a member with
`openknow-server user add EMAIL --role member`, and see everyone with
`openknow-server user list`.

**Bots** are users that upload on their own, such as a CI job. They can't sign in on
the web:

```bash
./bin/openknow-server user add ci-bot@example.com --bot   # prints an API token, once
OPENKNOW_SERVER=https://… OPENKNOW_TOKEN=okt_… openknow share SESSION --yes
```

Every trace is tagged with the coding agent that produced it (`claude-code` or
`opencode`), so
stats can be broken down by agent. Each revision also stores small stats (message,
tool and redaction counts, duration). Members and admins see totals, activity and a
per-person table at `/dashboard`, counting only the traces they can see.

### Tests

```bash
go test ./...                                        # unit tests
docker exec openknow-postgres-1 psql -U openknow -c 'create database openknow_test'
OPENKNOW_TEST_DATABASE_URL='postgres://openknow:openknow-dev-only@127.0.0.1:5433/openknow_test?sslmode=disable' \
  go test -p 1 ./...                                 # + server integration tests (wipes openknow_test)
```

## Use

```bash
openknow list                       # recent sessions; • marks this directory
openknow share --dry-run            # newest session here: redact, then open a local preview
openknow share ses_d7f6 --dry-run   # a specific session (id or unique prefix)
```

The dry run writes two files to `~/.cache/openknow/preview/`, both readable only by
you (mode 0600):

- `<session>.html` is the rendered page a reader would see.
- `<session>.json` is the exact redacted payload that would be uploaded.

Nothing leaves your machine.

Redaction runs our own rules first: API keys, cloud and Tigris keys, tokens, JWTs,
private keys, auth headers, URL credentials, and `*_SECRET=`-style env values. Then it
runs the [gitleaks](https://github.com/gitleaks/gitleaks) default rule set (200+
providers) as a broad net. Then it removes public IP addresses, public keys and key fingerprints.

Last, it replaces personal details with numbered stand-ins such as `[EMAIL_1]`, the same one each time:
email addresses, card numbers, IBANs, and your own name, username and computer name. Add people,
customers or projects with `openknow hide "Ada Lovelace" Acme`; that list stays on your machine.
Names you haven't listed stay in, so this doesn't make a session anonymous.

The server removes what it can recognize too, but refuses uploads with secrets. It **can't catch everything**, so check the preview before
sharing. The server runs the same checks again on every upload.

In a Claude Code or OpenCode chat, `openknow` uses that chat unless you name a session.
`openknow skill install` adds a skill so you can ask for it there: `/openknow` in Claude Code,
`@openknow` in OpenCode. It lives in `cmd/openknow/skill/SKILL.md`.

`openknow note FILE.md --type bug --title TITLE` saves a short write-up. `openknow lessons on` adds a
second skill that has the agent offer to write one, and ask every time.

`openknow search "WORDS"` finds notes and sessions you can read, and `openknow read LINK` prints one as
text (`--find "WORDS"` for the matching parts of a session, `--json` for scripts). `openknow recall on`
adds a skill that has the agent search when it's stuck. Search words are redacted before they're sent,
and bot tokens can't search or read.

Set `CLAUDE_CONFIG_DIR` if your Claude Code folder isn't `~/.claude`, and `OPENCODE_DB` to read
a different OpenCode database. The default is
`~/.local/share/opencode/opencode.db`, which is opened read-only.

Sharing again later uploads a new revision at the **same link**. Unchanged sessions
upload nothing. Anyone you've already shared with sees the new messages, and the trace
page has a revision picker for older ones.

```bash
openknow list                                   # "rev 2" = shared, "rev 2 *" = changed since
openknow grant friend@example.com               # invite a reader to this directory's newest share
openknow grant LINK friend@example.com --approve # let them read it, after they accept
openknow grant LINK friend@example.com --revoke # remove one (LINK, trace id or session id)
openknow unshare                                # permanent: every revision 404s for everyone
openknow-server purge TRACE_ID                  # admin: delete the content from storage too
```

Shared by mistake? The owner can change who reads a trace on its page, and `share`
and `grant` print the command that undoes them.

If a secret leaked, rotate it first, then unshare and purge.

## Theme

Pages use the design shared by Status Labs apps, dark by default. The Dark / Light
picker in the footer saves the choice in the browser. Colors, fonts and corners are
CSS variables in `internal/render/theme.css`; use those, not raw values.

The server serves the Geist fonts itself. Local previews use your system fonts, so
they never request anything.

## Layout

```text
cmd/openknow/        CLI
cmd/openknow-server/ server: serve, migrate, user, purge
deploy/              self-hosting: Compose and Caddy
internal/api/        REST types + client
internal/server/     API, magic-link auth, pages, Postgres, disk + S3 storage
internal/trace/      normalized trace format + content hash
internal/claudecode/ Claude Code session file reader
internal/opencode/   OpenCode SQLite reader
internal/redact/     secret redaction (shared by CLI and server)
internal/render/     trace page and the shared theme (html/template + embedded CSS/JS/fonts)
```
