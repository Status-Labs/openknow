-- Users are created by `openknow-server user add` (uploaders) or on first
-- magic-link sign-in (readers).
CREATE TABLE users (
  email      text PRIMARY KEY,
  role       text NOT NULL DEFAULT 'reader' CHECK (role IN ('reader', 'uploader', 'admin')),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- One trace per (owner, agent, session). Content lives in object storage as
-- immutable revisions; this row points at the current one.
CREATE TABLE traces (
  id            text PRIMARY KEY,
  owner_email   text NOT NULL REFERENCES users,
  agent         text NOT NULL,
  session_id    text NOT NULL,
  title         text NOT NULL DEFAULT '',
  cwd           text NOT NULL DEFAULT '',
  model         text NOT NULL DEFAULT '',
  current_rev   int  NOT NULL DEFAULT 0,
  message_count int  NOT NULL DEFAULT 0,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  revoked_at    timestamptz,
  search        tsvector,
  UNIQUE (owner_email, agent, session_id)
);
CREATE INDEX traces_search_idx ON traces USING gin (search);

CREATE TABLE revisions (
  trace_id      text NOT NULL REFERENCES traces ON DELETE CASCADE,
  rev           int  NOT NULL,
  object_key    text NOT NULL,
  sha256        text NOT NULL,
  message_count int  NOT NULL,
  size_bytes    int  NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (trace_id, rev)
);

CREATE TABLE grants (
  trace_id   text NOT NULL REFERENCES traces ON DELETE CASCADE,
  email      text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (trace_id, email)
);
CREATE INDEX grants_email_idx ON grants (email);

-- All tokens are stored as sha256 hashes.
CREATE TABLE login_tokens (
  token_hash text PRIMARY KEY,
  email      text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  used_at    timestamptz
);
CREATE INDEX login_tokens_email_idx ON login_tokens (email, created_at);

CREATE TABLE web_sessions (
  session_hash text PRIMARY KEY,
  email        text NOT NULL REFERENCES users ON DELETE CASCADE,
  csrf         text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL
);

CREATE TABLE api_tokens (
  token_hash   text PRIMARY KEY,
  id           text NOT NULL UNIQUE,
  email        text NOT NULL REFERENCES users ON DELETE CASCADE,
  name         text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at   timestamptz
);
CREATE INDEX api_tokens_email_idx ON api_tokens (email);
