package server

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Status-Labs/openknow/internal/api"
	"github.com/Status-Labs/openknow/internal/trace"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Roles. Members and admins can upload and see every trace owned by a member
// or admin. Guests see only traces granted to them.
const (
	RoleGuest  = "guest"
	RoleMember = "member"
	RoleAdmin  = "admin"
)

// Kinds of user. Bots upload with API tokens and can't sign in by email.
const (
	KindPerson = "person"
	KindBot    = "bot"
)

func isTeam(role string) bool { return role == RoleMember || role == RoleAdmin }

var (
	errNotFound = errors.New("not found")
	errRevoked  = errors.New("trace was unshared")
)

// DB wraps the Postgres pool with the app's queries.
type DB struct {
	pool *pgxpool.Pool
}

// OpenDB connects to Postgres.
func OpenDB(ctx context.Context, url string) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to Postgres: %w", err)
	}
	return &DB{pool: pool}, nil
}

// Close closes the pool.
func (d *DB) Close() { d.pool.Close() }

// Ping checks the connection (used by /readyz).
func (d *DB) Ping(ctx context.Context) error { return d.pool.Ping(ctx) }

// Migrate applies the pending embedded migrations in order, all or nothing. The
// lock keeps concurrent starts from racing. It belongs to the transaction, not
// the session, so it can't get stuck behind a transaction-mode connection pooler.
func (d *DB) Migrate(ctx context.Context) error {
	names, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727001)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
			name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
			return err
		}
		for _, name := range names {
			var done bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name = $1)`, name).Scan(&done); err != nil {
				return err
			}
			if done {
				continue
			}
			sql, err := migrationFS.ReadFile(name)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("migration %s: %w", name, err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1)`, name); err != nil {
				return err
			}
		}
		return nil
	})
}

// --- users ---

// SetUserRole creates the user or updates their role.
func (d *DB) SetUserRole(ctx context.Context, email, role string) error {
	return d.SetUser(ctx, email, role, KindPerson)
}

// SetUser creates the user or updates their role and kind.
func (d *DB) SetUser(ctx context.Context, email, role, kind string) error {
	_, err := d.pool.Exec(ctx, `INSERT INTO users (email, role, kind) VALUES ($1, $2, $3)
		ON CONFLICT (email) DO UPDATE SET role = EXCLUDED.role, kind = EXCLUDED.kind`, email, role, kind)
	return err
}

// User is a row of the users table.
type User struct {
	Email     string
	Role      string
	Kind      string
	CreatedAt time.Time
	Traces    int
	LastShare *time.Time
}

// ListUsers returns every user with their trace count, for the admin CLI.
func (d *DB) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := d.pool.Query(ctx, `SELECT u.email, u.role, u.kind, u.created_at,
		  count(t.id) FILTER (WHERE t.revoked_at IS NULL AND t.current_rev > 0), max(t.updated_at)
		FROM users u LEFT JOIN traces t ON t.owner_email = u.email
		GROUP BY u.email ORDER BY u.role, u.email`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (User, error) {
		var u User
		err := r.Scan(&u.Email, &u.Role, &u.Kind, &u.CreatedAt, &u.Traces, &u.LastShare)
		return u, err
	})
}

// EnsureGuest creates a guest row if the user doesn't exist yet.
func (d *DB) EnsureGuest(ctx context.Context, email string) error {
	_, err := d.pool.Exec(ctx, `INSERT INTO users (email) VALUES ($1) ON CONFLICT DO NOTHING`, email)
	return err
}

// UserRole returns the user's role, or "" if there is no such user.
func (d *DB) UserRole(ctx context.Context, email string) (string, error) {
	var role string
	err := d.pool.QueryRow(ctx, `SELECT role FROM users WHERE email = $1`, email).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return role, err
}

// CanSignIn reports whether email is a person user or has any grant or invite. Bots
// never get sign-in links.
func (d *DB) CanSignIn(ctx context.Context, email string) (bool, error) {
	var ok bool
	err := d.pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM users WHERE email = $1 AND kind = 'bot')
		AND (EXISTS (SELECT 1 FROM users WHERE email = $1)
		  OR EXISTS (SELECT 1 FROM (SELECT trace_id, email FROM grants UNION ALL SELECT trace_id, email FROM invites) g
		             JOIN traces t ON t.id = g.trace_id
		             WHERE g.email = $1 AND t.revoked_at IS NULL))`, email).Scan(&ok)
	return ok, err
}

// --- magic-link tokens ---

func (d *DB) CreateLoginToken(ctx context.Context, hash, email string, ttl time.Duration) error {
	_, err := d.pool.Exec(ctx, `INSERT INTO login_tokens (token_hash, email, expires_at)
		VALUES ($1, $2, now() + make_interval(secs => $3))`, hash, email, ttl.Seconds())
	return err
}

func (d *DB) RecentLoginTokens(ctx context.Context, email string, window time.Duration) (int, error) {
	var n int
	err := d.pool.QueryRow(ctx, `SELECT count(*) FROM login_tokens
		WHERE email = $1 AND created_at > now() - make_interval(secs => $2)`, email, window.Seconds()).Scan(&n)
	return n, err
}

// PeekLoginToken returns the email for a valid, unused token without using it.
func (d *DB) PeekLoginToken(ctx context.Context, hash string) (string, error) {
	var email string
	err := d.pool.QueryRow(ctx, `SELECT email FROM login_tokens
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()`, hash).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errNotFound
	}
	return email, err
}

// ConsumeLoginToken atomically marks a valid token used and returns its email.
// Concurrent calls with the same token: exactly one succeeds.
func (d *DB) ConsumeLoginToken(ctx context.Context, hash string) (string, error) {
	var email string
	err := d.pool.QueryRow(ctx, `UPDATE login_tokens SET used_at = now()
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		RETURNING email`, hash).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errNotFound
	}
	return email, err
}

// --- web sessions ---

func (d *DB) CreateSession(ctx context.Context, hash, email, csrf string, ttl time.Duration) error {
	_, err := d.pool.Exec(ctx, `INSERT INTO web_sessions (session_hash, email, csrf, expires_at)
		VALUES ($1, $2, $3, now() + make_interval(secs => $4))`, hash, email, csrf, ttl.Seconds())
	return err
}

type session struct {
	Email string
	Role  string
	CSRF  string
}

// Team reports whether the user is a member or admin.
func (s *session) Team() bool { return isTeam(s.Role) }

func (d *DB) Session(ctx context.Context, hash string) (*session, error) {
	var s session
	err := d.pool.QueryRow(ctx, `SELECT s.email, u.role, s.csrf FROM web_sessions s
		JOIN users u ON u.email = s.email
		WHERE s.session_hash = $1 AND s.expires_at > now() AND u.kind = 'person'`, hash).Scan(&s.Email, &s.Role, &s.CSRF)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	return &s, err
}

func (d *DB) DeleteSession(ctx context.Context, hash string) error {
	_, err := d.pool.Exec(ctx, `DELETE FROM web_sessions WHERE session_hash = $1`, hash)
	return err
}

// --- API tokens ---

func (d *DB) CreateAPIToken(ctx context.Context, hash, id, email, name string) error {
	_, err := d.pool.Exec(ctx, `INSERT INTO api_tokens (token_hash, id, email, name) VALUES ($1, $2, $3, $4)`,
		hash, id, email, name)
	return err
}

// APITokenUser returns the owner, role and kind of an active token and
// records its use.
func (d *DB) APITokenUser(ctx context.Context, hash string) (email, role, kind string, err error) {
	err = d.pool.QueryRow(ctx, `UPDATE api_tokens t SET last_used_at = now()
		FROM users u WHERE u.email = t.email AND t.token_hash = $1 AND t.revoked_at IS NULL
		RETURNING t.email, u.role, u.kind`, hash).Scan(&email, &role, &kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", "", errNotFound
	}
	return email, role, kind, err
}

type apiToken struct {
	ID         string
	Name       string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

func (d *DB) ListAPITokens(ctx context.Context, email string) ([]apiToken, error) {
	rows, err := d.pool.Query(ctx, `SELECT id, name, created_at, last_used_at FROM api_tokens
		WHERE email = $1 AND revoked_at IS NULL ORDER BY created_at DESC`, email)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (apiToken, error) {
		var t apiToken
		err := r.Scan(&t.ID, &t.Name, &t.CreatedAt, &t.LastUsedAt)
		return t, err
	})
}

func (d *DB) RevokeAPIToken(ctx context.Context, email, id string) error {
	_, err := d.pool.Exec(ctx, `UPDATE api_tokens SET revoked_at = now()
		WHERE email = $1 AND id = $2 AND revoked_at IS NULL`, email, id)
	return err
}

// --- traces ---

type saveResult struct {
	ID        string
	Rev       int
	Created   bool
	Unchanged bool
	traceAccess
}

// putFunc writes the snapshot for (id, rev) to object storage and returns its
// key and size.
type putFunc func(ctx context.Context, id string, rev int) (key string, size int, err error)

// SaveSnapshot records an upload. It locks the trace row for the whole
// operation, including the object write, so concurrent uploads of the same
// session queue up and each gets a distinct revision. Grants and team access are
// applied whether or not the content changed; newTeam is the access a new trace
// starts with.
func (d *DB) SaveSnapshot(ctx context.Context, owner, newID string, t *trace.Trace, hash, searchText string,
	grants []string, team, newTeam bool, put putFunc) (*saveResult, error) {
	stats := t.ComputeStats()
	res := &saveResult{}
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO traces (id, owner_email, agent, session_id, team)
			VALUES ($1, $2, $3, $4, $5) ON CONFLICT (owner_email, agent, session_id) DO NOTHING`,
			newID, owner, t.Agent, t.SessionID, newTeam)
		if err != nil {
			return err
		}
		res.Created = tag.RowsAffected() == 1

		var currentRev int
		var revoked *time.Time
		if err := tx.QueryRow(ctx, `SELECT id, current_rev, revoked_at FROM traces
			WHERE owner_email = $1 AND agent = $2 AND session_id = $3 FOR UPDATE`,
			owner, t.Agent, t.SessionID).Scan(&res.ID, &currentRev, &revoked); err != nil {
			return err
		}
		if revoked != nil {
			return errRevoked
		}

		var currentHash string
		if currentRev > 0 {
			if err := tx.QueryRow(ctx, `SELECT sha256 FROM revisions WHERE trace_id = $1 AND rev = $2`,
				res.ID, currentRev).Scan(&currentHash); err != nil {
				return err
			}
		}

		if currentHash == hash {
			res.Rev, res.Unchanged = currentRev, true
		} else {
			res.Rev = currentRev + 1
			key, size, err := put(ctx, res.ID, res.Rev)
			if err != nil {
				return fmt.Errorf("store snapshot: %w", err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO revisions (trace_id, rev, object_key, sha256, message_count, size_bytes, stats)
				VALUES ($1, $2, $3, $4, $5, $6, $7)`, res.ID, res.Rev, key, hash, len(t.Messages), size, stats); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE traces SET current_rev = $2, title = $3, cwd = $4, model = $5,
				message_count = $6, tool_count = $7, note_type = $9, updated_at = now(), search = to_tsvector('simple', $8) WHERE id = $1`,
				res.ID, res.Rev, t.Title, t.Cwd, t.Model, len(t.Messages), stats.ToolCalls, searchText, t.NoteType); err != nil {
				return err
			}
		}

		change := accessChange{Add: grants}
		if team {
			change.Team = &team
		}
		access, err := applyAccess(ctx, tx, res.ID, owner, change)
		res.traceAccess = access
		return err
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

type traceRow struct {
	ID         string
	OwnerEmail string
	OwnerKind  string
	Title      string
	Agent      string
	SessionID  string
	CurrentRev int
	Messages   int
	Tools      int
	UpdatedAt  time.Time
	NoteType   string // empty for sessions
	Cwd        string // the project name, for notes
	Team       bool   // every member can read it
	Granted    bool   // the viewer has an explicit grant
	Readers    int    // people it's shared with by email
	Matched    int    // how many of the words searched for it has
}

const traceCols = `t.id, t.owner_email, o.kind, t.title, t.agent, t.session_id, t.current_rev,
	t.message_count, t.tool_count, t.updated_at, t.team, t.note_type, t.cwd`

func scanTrace(r pgx.Row, extra ...any) (traceRow, error) {
	var t traceRow
	err := r.Scan(append([]any{&t.ID, &t.OwnerEmail, &t.OwnerKind, &t.Title, &t.Agent, &t.SessionID,
		&t.CurrentRev, &t.Messages, &t.Tools, &t.UpdatedAt, &t.Team, &t.NoteType, &t.Cwd}, extra...)...)
	return t, err
}

// visibleTo is the access rule, with $1 = the viewer's email: owners, granted
// readers, and, if a member or admin shared the trace with the team, every
// member and admin. Admins get no extra access.
// The traces table must be aliased t and its owner's users row o.
const visibleTo = `t.revoked_at IS NULL AND t.current_rev > 0 AND (
	t.owner_email = $1
	OR EXISTS (SELECT 1 FROM grants g WHERE g.trace_id = t.id AND g.email = $1)
	OR (t.team AND o.role IN ('member', 'admin')
	    AND EXISTS (SELECT 1 FROM users v WHERE v.email = $1 AND v.role IN ('member', 'admin'))))`

// ViewableTrace returns the trace if email may see it. Anything else,
// including unshared traces, is errNotFound.
func (d *DB) ViewableTrace(ctx context.Context, id, email string) (*traceRow, error) {
	t, err := scanTrace(d.pool.QueryRow(ctx, `SELECT `+traceCols+`
		FROM traces t JOIN users o ON o.email = t.owner_email
		WHERE t.id = $2 AND `+visibleTo, email, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	return &t, err
}

// RevisionKey returns the object key for a revision.
func (d *DB) RevisionKey(ctx context.Context, id string, rev int) (string, error) {
	var key string
	err := d.pool.QueryRow(ctx, `SELECT object_key FROM revisions WHERE trace_id = $1 AND rev = $2`, id, rev).Scan(&key)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errNotFound
	}
	return key, err
}

type revisionRow struct {
	Rev       int
	Messages  int
	CreatedAt time.Time
}

// Revisions lists a trace's revisions, newest first. Callers check access.
func (d *DB) Revisions(ctx context.Context, id string) ([]revisionRow, error) {
	rows, err := d.pool.Query(ctx, `SELECT rev, message_count, created_at FROM revisions
		WHERE trace_id = $1 ORDER BY rev DESC`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (revisionRow, error) {
		var v revisionRow
		err := r.Scan(&v.Rev, &v.Messages, &v.CreatedAt)
		return v, err
	})
}

// traceFilter narrows a list of traces. Empty fields match everything.
type traceFilter struct {
	Owner string
	Kind  string // "sessions" or "notes"
	Query string // what to search for, as typed

	search *searchQuery // Query, parsed
}

// VisibleTraces lists traces the user may see, newest first. A search puts notes
// first, since they're short and say what the answer was, then the best matches.
func (d *DB) VisibleTraces(ctx context.Context, email string, f traceFilter, limit int) ([]traceRow, error) {
	q := f.search
	if q == nil {
		var err error
		if q, err = d.ParseQuery(ctx, f.Query); err != nil {
			return nil, err
		}
	}
	searching := f.Query != "" || f.search != nil
	if searching && len(q.terms) == 0 {
		return nil, nil
	}
	rows, err := d.pool.Query(ctx, `SELECT `+traceCols+`,
		  EXISTS (SELECT 1 FROM grants g WHERE g.trace_id = t.id AND g.email = $1),
		  (SELECT count(*) FROM grants g WHERE g.trace_id = t.id), s.matched
		FROM traces t JOIN users o ON o.email = t.owner_email
		CROSS JOIN LATERAL (SELECT count(*) AS matched FROM unnest($5::text[]) w WHERE t.search @@ w::tsquery) s
		WHERE ($3 = '' OR t.owner_email = $3)
		  AND ($4 = '' OR (t.agent = 'note') = ($4 = 'notes'))
		  AND ($6::text = '' OR (t.search @@ $6::text::tsquery AND s.matched >= $8
		       AND ($7::text = '' OR NOT t.search @@ $7::text::tsquery)))
		  AND `+visibleTo+`
		ORDER BY ($6::text <> '' AND t.agent = 'note') DESC, s.matched DESC,
		  CASE WHEN $6::text <> '' THEN ts_rank_cd(t.search, $6::text::tsquery, 1) END DESC, t.updated_at DESC
		LIMIT $2`, email, limit, f.Owner, f.Kind, q.list(), orQueries(q.list()), orQueries(q.exclude), q.minMatch())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (traceRow, error) {
		var granted bool
		var readers, matched int
		t, err := scanTrace(r, &granted, &readers, &matched)
		t.Granted, t.Readers, t.Matched = granted, readers, matched
		return t, err
	})
}

// OwnTraces lists the owner's shared traces, optionally for one agent and
// session. Unshared traces are included with Revoked set.
func (d *DB) OwnTraces(ctx context.Context, owner, agent, sessionID string) ([]ownTrace, error) {
	rows, err := d.pool.Query(ctx, `SELECT `+traceCols+`, t.revoked_at IS NOT NULL,
		  coalesce((SELECT array_agg(g.email ORDER BY g.email) FROM grants g WHERE g.trace_id = t.id), '{}'),
		  (SELECT coalesce(jsonb_agg(jsonb_build_object('email', i.email, 'accepted', i.accepted_at IS NOT NULL, 'emailed', i.emailed)
		     ORDER BY i.email), '[]') FROM invites i WHERE i.trace_id = t.id)
		FROM traces t JOIN users o ON o.email = t.owner_email
		WHERE t.owner_email = $1 AND ($2 = '' OR t.agent = $2) AND ($3 = '' OR t.session_id = $3)
		  AND (t.current_rev > 0 OR t.revoked_at IS NOT NULL)
		ORDER BY t.updated_at DESC LIMIT 1000`, owner, agent, sessionID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ownTrace, error) {
		var o ownTrace
		var err error
		o.traceRow, err = scanTrace(r, &o.Revoked, &o.Grants, &o.Invites)
		return o, err
	})
}

type ownTrace struct {
	traceRow
	Revoked bool
	Grants  []string
	Invites []api.Invite
}

// ownedTrace locks the caller's live trace row for update inside tx. Traces
// owned by someone else are errNotFound, unless asAdmin.
func ownedTrace(ctx context.Context, tx pgx.Tx, id, owner string, asAdmin bool) error {
	var revoked *time.Time
	err := tx.QueryRow(ctx, `SELECT revoked_at FROM traces WHERE id = $1 AND (owner_email = $2 OR $3)
		FOR UPDATE`, id, owner, asAdmin).Scan(&revoked)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return errNotFound
	case err != nil:
		return err
	case revoked != nil:
		return errRevoked
	}
	return nil
}

// Readers lists the emails a trace is shared with. Callers check access.
func (d *DB) Readers(ctx context.Context, id string) ([]string, error) {
	rows, err := d.pool.Query(ctx, `SELECT email FROM grants WHERE trace_id = $1 ORDER BY email`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// traceAccess is who can read a trace besides its owner, and who may soon.
type traceAccess struct {
	Team    bool
	Grants  []string
	Invites []api.Invite // can't read it yet

	// Who this change invited and approved, to email them.
	newInvites, approved []string
}

type accessChange struct {
	Add     []string // invite, unless they can read it already
	Approve []string // let these read it; they must have accepted
	Remove  []string // readers and invitees
	Team    *bool    // nil leaves it as it is
}

// UpdateAccess changes who can read the owner's trace and returns the result.
func (d *DB) UpdateAccess(ctx context.Context, id, owner string, c accessChange) (traceAccess, error) {
	var out traceAccess
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if err := ownedTrace(ctx, tx, id, owner, false); err != nil {
			return err
		}
		var err error
		out, err = applyAccess(ctx, tx, id, owner, c)
		return err
	})
	return out, err
}

// applyAccess makes the change inside tx. Callers check ownership.
func applyAccess(ctx context.Context, tx pgx.Tx, id, owner string, c accessChange) (traceAccess, error) {
	var out traceAccess
	var bot bool
	if err := tx.QueryRow(ctx, `SELECT kind = 'bot' FROM users WHERE email = $1`, owner).Scan(&bot); err != nil {
		return out, err
	}
	for _, g := range c.Add {
		if g == owner {
			continue
		}
		if bot { // it can't sign in to approve anyone
			if _, err := tx.Exec(ctx, `INSERT INTO grants (trace_id, email) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, g); err != nil {
				return out, err
			}
			continue
		}
		tag, err := tx.Exec(ctx, `INSERT INTO invites (trace_id, email)
			SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM grants WHERE trace_id = $1 AND email = $2)
			ON CONFLICT DO NOTHING`, id, g)
		if err != nil {
			return out, err
		}
		if tag.RowsAffected() == 1 {
			out.newInvites = append(out.newInvites, g)
		}
	}
	for _, g := range c.Approve {
		tag, err := tx.Exec(ctx, `WITH ok AS (DELETE FROM invites WHERE trace_id = $1 AND email = $2 AND accepted_at IS NOT NULL RETURNING trace_id, email)
			INSERT INTO grants (trace_id, email) SELECT trace_id, email FROM ok ON CONFLICT DO NOTHING`, id, g)
		if err != nil {
			return out, err
		}
		if tag.RowsAffected() == 1 {
			out.approved = append(out.approved, g)
			continue
		}
		var reads bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM grants WHERE trace_id = $1 AND email = $2)`, id, g).Scan(&reads); err != nil {
			return out, err
		}
		if !reads {
			return out, errNotAccepted
		}
	}
	if len(c.Remove) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM grants WHERE trace_id = $1 AND email = ANY($2)`, id, c.Remove); err != nil {
			return out, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM invites WHERE trace_id = $1 AND email = ANY($2)`, id, c.Remove); err != nil {
			return out, err
		}
	}
	if err := tx.QueryRow(ctx, `UPDATE traces SET team = coalesce($2, team) WHERE id = $1 RETURNING team`, id, c.Team).Scan(&out.Team); err != nil {
		return out, err
	}
	rows, err := tx.Query(ctx, `SELECT email FROM grants WHERE trace_id = $1 ORDER BY email`, id)
	if err != nil {
		return out, err
	}
	if out.Grants, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return out, err
	}
	rows, err = tx.Query(ctx, `SELECT `+inviteCols+` FROM invites WHERE trace_id = $1 ORDER BY email`, id)
	if err != nil {
		return out, err
	}
	out.Invites, err = pgx.CollectRows(rows, scanInvite)
	return out, err
}

// Unshare permanently tombstones a trace: every revision 404s and later
// uploads of the same session are refused. Content stays in storage until
// purged. Admins may unshare anyone's trace.
func (d *DB) Unshare(ctx context.Context, id, owner string, asAdmin bool) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if err := ownedTrace(ctx, tx, id, owner, asAdmin); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE traces SET revoked_at = now() WHERE id = $1`, id)
		return err
	})
}

// Purge removes a trace's content for good: object keys are returned for the
// caller to delete, revisions and grants are deleted, and the trace row stays
// as a content-free tombstone so the session can't be re-shared by accident.
// del is called inside the transaction; if it fails, nothing changes.
func (d *DB) Purge(ctx context.Context, id string, del func(keys []string) error) (int, error) {
	var n int
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT true FROM traces WHERE id = $1 FOR UPDATE`, id).Scan(&exists); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound
			}
			return err
		}
		rows, err := tx.Query(ctx, `SELECT object_key FROM revisions WHERE trace_id = $1`, id)
		if err != nil {
			return err
		}
		keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		n = len(keys)
		if _, err := tx.Exec(ctx, `DELETE FROM revisions WHERE trace_id = $1;`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM grants WHERE trace_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM invites WHERE trace_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE traces SET revoked_at = coalesce(revoked_at, now()), current_rev = 0,
			title = '', cwd = '', model = '', note_type = '', message_count = 0, tool_count = 0, search = NULL WHERE id = $1`, id); err != nil {
			return err
		}
		return del(keys)
	})
	return n, err
}

// Cleanup deletes expired login tokens and sessions.
func (d *DB) Cleanup(ctx context.Context) error {
	_, err := d.pool.Exec(ctx, `DELETE FROM login_tokens WHERE expires_at < now() - interval '1 day';
		DELETE FROM web_sessions WHERE expires_at < now()`)
	return err
}

func normalizeEmail(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// PurgeTrace deletes a trace's stored snapshots and leaves a content-free
// tombstone. It returns the number of revisions removed.
func PurgeTrace(ctx context.Context, db *DB, objects Objects, id string) (int, error) {
	return db.Purge(ctx, id, func(keys []string) error {
		for _, k := range keys {
			if err := objects.Delete(ctx, k); err != nil {
				return fmt.Errorf("delete %s: %w", k, err)
			}
		}
		return nil
	})
}
