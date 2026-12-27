-- People the owner added who can't read the trace yet: they accept, then the owner
-- approves, which moves them to grants. They have their own table so that nothing
-- that reads grants can mistake them for readers. Existing readers keep access.
CREATE TABLE invites (
  trace_id    text NOT NULL REFERENCES traces ON DELETE CASCADE,
  email       text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  emailed     boolean NOT NULL DEFAULT false,
  accepted_at timestamptz,
  PRIMARY KEY (trace_id, email)
);
CREATE INDEX invites_email_idx ON invites (email);
