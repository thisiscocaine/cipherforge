-- Security hardening: enforce team membership caps at the database boundary.
-- This trigger closes the race where concurrent invitations could exceed six members.
PRAGMA foreign_keys = ON;

CREATE UNIQUE INDEX IF NOT EXISTS team_one_owner_idx
  ON team_members(team_id) WHERE role = 'owner';

CREATE TRIGGER IF NOT EXISTS team_member_limit_before_insert
BEFORE INSERT ON team_members
WHEN (SELECT COUNT(*) FROM team_members WHERE team_id = NEW.team_id) >= 6
BEGIN
  SELECT RAISE(ABORT, 'team member limit reached');
END;

CREATE TRIGGER IF NOT EXISTS team_member_limit_before_update
BEFORE UPDATE OF team_id ON team_members
WHEN NEW.team_id != OLD.team_id
 AND (SELECT COUNT(*) FROM team_members WHERE team_id = NEW.team_id) >= 6
BEGIN
  SELECT RAISE(ABORT, 'team member limit reached');
END;

CREATE INDEX IF NOT EXISTS audit_actor_created_idx ON audit_logs(actor_id, created_at DESC);
CREATE INDEX IF NOT EXISTS attempts_event_team_time_idx ON attempts(event_id, team_id, attempted_at DESC);
CREATE INDEX IF NOT EXISTS solves_event_challenge_time_idx ON solves(event_id, challenge_id, solved_at);

-- v1.1 moves browser auth from JavaScript-readable bearer storage to HttpOnly
-- cookies. Revoke all pre-hardening sessions so no legacy credentials survive.
DELETE FROM sessions;
