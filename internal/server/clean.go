package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/Status-Labs/openknow/internal/redact"
	"github.com/Status-Labs/openknow/internal/trace"
)

// StoredRevision names one stored revision of a trace.
type StoredRevision struct {
	TraceID string
	Rev     int
}

// StoredRevisions lists every stored revision, including those of unshared traces.
func (d *DB) StoredRevisions(ctx context.Context) ([]StoredRevision, error) {
	rows, err := d.pool.Query(ctx, `SELECT trace_id, rev FROM revisions ORDER BY trace_id, rev`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[StoredRevision])
}

// CleanRevision applies today's redaction to a stored revision and returns what
// it found. Unless write is set, it changes nothing.
//
// Files are never overwritten: it writes a cleaned copy, points the database at it
// and then deletes the original, so the database always names a complete file. The
// trace stays locked until then, so uploads and purges wait.
func CleanRevision(ctx context.Context, db *DB, objects Objects, r StoredRevision, known []redact.Known, write bool) ([]redact.Finding, error) {
	var findings []redact.Finding
	var oldKey, newKey string
	err := pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		var owner string
		var current int
		err := tx.QueryRow(ctx, `SELECT owner_email, current_rev FROM traces WHERE id = $1 FOR UPDATE`, r.TraceID).Scan(&owner, &current)
		if err == nil {
			err = tx.QueryRow(ctx, `SELECT object_key FROM revisions WHERE trace_id = $1 AND rev = $2`, r.TraceID, r.Rev).Scan(&oldKey)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // purged since it was listed
		}
		if err != nil {
			return err
		}
		data, err := objects.Get(ctx, oldKey)
		if err != nil {
			return fmt.Errorf("read %s: %w", oldKey, err)
		}
		var t trace.Trace
		if err := json.Unmarshal(data, &t); err != nil {
			return fmt.Errorf("read %s: %w", oldKey, err)
		}
		var red *trace.Trace
		red, findings = redact.Trace(&t, known...)
		if len(findings) == 0 || !write {
			return nil
		}
		hash, err := red.ContentHash()
		if err != nil {
			return err
		}
		if data, err = json.Marshal(red); err != nil {
			return err
		}
		key := objectKey(red, r.TraceID, r.Rev, owner, t.UploadedAt)
		if err := objects.Put(ctx, key, data); err != nil {
			return fmt.Errorf("write %s: %w", key, err)
		}
		newKey = key
		if _, err := tx.Exec(ctx, `UPDATE revisions SET object_key = $3, sha256 = $4, size_bytes = $5, stats = $6
			WHERE trace_id = $1 AND rev = $2`, r.TraceID, r.Rev, key, hash, len(data), red.ComputeStats()); err != nil {
			return err
		}
		if r.Rev != current {
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE traces SET title = $2, cwd = $3, model = $4, search = to_tsvector('simple', $5) WHERE id = $1`,
			r.TraceID, red.Title, red.Cwd, red.Model, searchText(red))
		return err
	})
	if err != nil {
		if newKey != "" {
			return nil, fmt.Errorf("%w (the copy at %s may be unused)", err, newKey)
		}
		return nil, err
	}
	if newKey != "" {
		if err := objects.Delete(ctx, oldKey); err != nil {
			return findings, fmt.Errorf("cleaned, but the original is still at %s; delete it by hand: %w", oldKey, err)
		}
	}
	return findings, nil
}
