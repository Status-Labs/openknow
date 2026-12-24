-- Roles become guest / member / admin. Members and admins see every trace
-- owned by a member or admin; guests see only traces granted to them.
ALTER TABLE users DROP CONSTRAINT users_role_check;
UPDATE users SET role = CASE role WHEN 'uploader' THEN 'member' WHEN 'reader' THEN 'guest' ELSE role END;
ALTER TABLE users ALTER COLUMN role SET DEFAULT 'guest';
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('guest', 'member', 'admin'));

-- Bots upload with API tokens and can't sign in by email.
ALTER TABLE users ADD COLUMN kind text NOT NULL DEFAULT 'person' CHECK (kind IN ('person', 'bot'));

-- Small per-revision stats computed at upload, for the dashboard later.
ALTER TABLE revisions ADD COLUMN stats jsonb NOT NULL DEFAULT '{}';
ALTER TABLE traces ADD COLUMN tool_count int NOT NULL DEFAULT 0;
