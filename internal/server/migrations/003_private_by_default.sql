-- Members could read every trace a member shared. Traces shared before this
-- stay that way; new ones are private until their owner shares them with the team.
ALTER TABLE traces ADD COLUMN team boolean NOT NULL DEFAULT true;
ALTER TABLE traces ALTER COLUMN team SET DEFAULT false;
