package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Status-Labs/openknow/internal/trace"
)

// rawPrefix holds the files the server writes. docs/analytics.md keeps lake/ free
// for tables made from them.
const rawPrefix = "raw/"

// objectKey names a stored revision so that people can find it by hand and DuckDB
// can skip what a query doesn't need, by reading date and owner as columns:
//
//	raw/sessions/date=2026-12-26/owner=alice@example.com/claude-code.fix-login.<id>.r0002.<random>.json
//	raw/notes/date=2026-12-26/owner=alice@example.com/bug.fix-login.<id>.r0001.<random>.json
//
// The date is when the revision was uploaded (UTC), so new files only ever appear
// under the newest date. Who can read a trace isn't in the key, because that
// changes and files don't.
func objectKey(t *trace.Trace, id string, rev int, owner string, uploaded time.Time) string {
	kind, label := "sessions", t.Agent
	if t.IsNote() {
		kind, label = "notes", t.NoteType
	}
	return fmt.Sprintf("%s%s/date=%s/owner=%s/%s.%s.%s.r%04d.%s.json", rawPrefix, kind,
		uploaded.UTC().Format(time.DateOnly), keyValue(owner), label, slug(t.Title), id, rev,
		// The random part keeps keys unique if a rev number is reused after a failed commit.
		randomToken(6))
}

// keyValue percent-encodes what isn't safe in a file name or a key=value folder.
func keyValue(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("@.-_", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// slug shortens a title to a-z, 0-9 and single dashes.
func slug(title string) string {
	const limit = 48
	var b strings.Builder
	for _, r := range strings.ToLower(title) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
		if b.Len() >= limit {
			break
		}
	}
	if s := strings.Trim(b.String(), "-"); s != "" {
		return s
	}
	return "untitled"
}

// ObjectMove is one stored revision and its key in the current layout.
type ObjectMove struct {
	TraceID  string
	Rev      int
	From, To string
}

// OldObjects lists revisions stored under keys from before the current layout.
func (d *DB) OldObjects(ctx context.Context) ([]ObjectMove, error) {
	rows, err := d.pool.Query(ctx, `SELECT r.trace_id, r.rev, r.object_key, r.created_at, t.owner_email, t.agent, t.note_type, t.title
		FROM revisions r JOIN traces t ON t.id = r.trace_id
		WHERE NOT starts_with(r.object_key, $1) ORDER BY r.created_at`, rawPrefix)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ObjectMove, error) {
		var m ObjectMove
		var t trace.Trace
		var owner string
		var created time.Time
		err := r.Scan(&m.TraceID, &m.Rev, &m.From, &created, &owner, &t.Agent, &t.NoteType, &t.Title)
		m.To = objectKey(&t, m.TraceID, m.Rev, owner, created)
		return m, err
	})
}

// MoveObject copies one revision to its new key, points the database at the copy
// and then deletes the original. It's safe to stop at any point: the database
// always names a complete file. The trace stays locked until it points at the
// copy, so a purge can't miss it.
func MoveObject(ctx context.Context, db *DB, objects Objects, m ObjectMove) error {
	var moved bool
	err := pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM traces WHERE id = $1 FOR UPDATE`, m.TraceID); err != nil {
			return err
		}
		var key string
		err := tx.QueryRow(ctx, `SELECT object_key FROM revisions WHERE trace_id = $1 AND rev = $2`, m.TraceID, m.Rev).Scan(&key)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && key != m.From {
			return nil // purged or already moved
		}
		if err != nil {
			return err
		}
		data, err := objects.Get(ctx, m.From)
		if err != nil {
			return fmt.Errorf("read %s: %w", m.From, err)
		}
		if err := objects.Put(ctx, m.To, data); err != nil {
			return fmt.Errorf("write %s: %w", m.To, err)
		}
		moved = true
		_, err = tx.Exec(ctx, `UPDATE revisions SET object_key = $3 WHERE trace_id = $1 AND rev = $2`, m.TraceID, m.Rev, m.To)
		return err
	})
	if err != nil {
		if moved {
			return fmt.Errorf("%w (the copy at %s is unused; delete it by hand)", err, m.To)
		}
		return err
	}
	if !moved {
		return nil
	}
	if err := objects.Delete(ctx, m.From); err != nil {
		return fmt.Errorf("moved, but the original is still at %s; delete it by hand: %w", m.From, err)
	}
	return nil
}
