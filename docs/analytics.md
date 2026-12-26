# Querying the bucket with DuckDB and DuckLake

The server stores each uploaded revision as one JSON file that never changes:

```
raw/sessions/date=2026-12-26/owner=alice@example.com/claude-code.fix-login.<trace id>.r0002.<random>.json
raw/notes/date=2026-12-26/owner=alice@example.com/bug.checkout-hangs.<trace id>.r0001.<random>.json
lake/                                    not used by the server; keep DuckLake's files here
```

- **`date`** is the day that revision was uploaded, in UTC. DuckDB reads `date` and `owner` as
  columns and skips folders a query doesn't need.
- **By hand:** open the day, then the person, then look for the title. The trace ID is the one in the
  link, `/t/<trace id>`. `r0002` is the revision.
- Unusual characters in an email address are percent-encoded. DuckDB decodes them.

**These files include private sessions.** Who may read a trace is in Postgres, because it changes.
Give bucket keys only to people who may read everything, and use the `team` filter below for anything
you show to others.

## Connect

Use a read-only key for this bucket. This is for Tigris; change `ENDPOINT` for other stores.

```sql
INSTALL httpfs; LOAD httpfs;
CREATE SECRET openknow (
  TYPE s3, KEY_ID 'YOUR_KEY_ID', SECRET 'YOUR_SECRET',
  ENDPOINT 't3.storage.dev', REGION 'auto', SCOPE 's3://YOUR_BUCKET'
);
```

## Views

`tools.input` can be an object, a list or text, so it's read as JSON.

```sql
CREATE VIEW revisions AS
SELECT * FROM read_json('s3://YOUR_BUCKET/raw/*/*/*/*.json',
  hive_partitioning = true, filename = true, maximum_object_size = 67108864,
  columns = {
    id: 'VARCHAR', rev: 'INTEGER', uploaded_at: 'TIMESTAMPTZ',
    agent: 'VARCHAR', note_type: 'VARCHAR', session_id: 'VARCHAR',
    title: 'VARCHAR', cwd: 'VARCHAR', model: 'VARCHAR',
    created_at: 'TIMESTAMPTZ', updated_at: 'TIMESTAMPTZ',
    messages: 'STRUCT(role VARCHAR, "text" VARCHAR, created_at TIMESTAMPTZ,
      tools STRUCT(name VARCHAR, status VARCHAR, input JSON, output VARCHAR, error BOOLEAN)[])[]'
  });

-- Each upload of a session has the whole session, so count only the newest one.
CREATE VIEW traces AS
SELECT * FROM revisions QUALIFY row_number() OVER (PARTITION BY id ORDER BY rev DESC) = 1;

CREATE VIEW messages AS
SELECT id, owner, agent, title, m.n, m.message.role, m.message."text", m.message.created_at, m.message.tools
FROM traces, unnest(list_transform(messages, lambda message, n: {n: n, message: message})) AS u(m);

CREATE VIEW tool_calls AS
SELECT id, owner, agent, n AS message, t.name, t.input, t.output, coalesce(t.error, false) AS error
FROM messages, unnest(tools) AS u(t);
```

## Examples

```sql
-- Which tools fail most?
SELECT name, count(*) AS calls, round(100 * avg(error::INT), 1) AS failed_pct
FROM tool_calls GROUP BY name ORDER BY calls DESC;

-- Recent lessons. The date filter means only those folders are read.
SELECT date, owner, note_type, title, messages[1]."text"
FROM revisions WHERE agent = 'note' AND date >= current_date - 30;
```

### Only what's shared with the team

```sql
INSTALL postgres; LOAD postgres;
ATTACH 'YOUR_DATABASE_URL' AS pg (TYPE postgres, READ_ONLY);

CREATE VIEW team_traces AS
SELECT t.* FROM traces t JOIN pg.public.traces p ON p.id = t.id
WHERE p.team AND p.revoked_at IS NULL;
```

## DuckLake

DuckLake keeps tables as Parquet files, which are much faster than JSON once there's a lot of it.
This keeps its catalog in a local file; it can also be a Postgres database of its own. The row limit of
0 keeps session text out of the catalog, so purging only has to deal with the files.

```sql
INSTALL ducklake; LOAD ducklake;
ATTACH 'ducklake:openknow.ducklake' AS lake (DATA_PATH 's3://YOUR_BUCKET/lake/', DATA_INLINING_ROW_LIMIT 0);

CREATE TABLE IF NOT EXISTS lake.revisions AS SELECT * FROM revisions LIMIT 0;
ALTER TABLE lake.revisions SET PARTITIONED BY (year(date), month(date));

-- Run this as often as you like. It adds only files that aren't in the lake yet.
INSERT INTO lake.revisions BY NAME
SELECT * FROM revisions r
WHERE date >= (SELECT coalesce(max(date), DATE '2000-01-01') - 1 FROM lake.revisions)
  AND NOT EXISTS (SELECT 1 FROM lake.revisions l WHERE l.id = r.id AND l.rev = r.rev);
```

**`openknow-server purge` doesn't reach copies in the lake.** After purging a trace, delete it there
too, including from old snapshots:

```sql
DELETE FROM lake.revisions WHERE id = 'TRACE_ID';
CALL ducklake_rewrite_data_files('lake', delete_threshold => 0);
CALL ducklake_expire_snapshots('lake', older_than => now());
CALL ducklake_cleanup_old_files('lake', cleanup_all => true);
```

## Files from before v0.3

Older versions stored files as `traces/<trace id>/<rev>-<random>.json`. The server still reads them,
but the queries above don't. To move them, on the server:

```bash
openknow-server move-objects         # lists what would move
openknow-server move-objects --yes   # copies each file, updates the database, deletes the original
```
