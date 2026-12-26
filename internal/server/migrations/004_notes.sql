-- Notes are short write-ups (a solved bug, a breakthrough, a lesson), stored
-- like sessions with agent 'note'. Empty for sessions.
ALTER TABLE traces ADD COLUMN note_type text NOT NULL DEFAULT '';
