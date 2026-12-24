-- Forward migration from CipherForge v0.2 to the hybrid competition engine.
-- Keep the original v0.2 challenges/solves/attempts under legacy_* tables so
-- existing accounts and history survive an in-place upgrade.
PRAGMA foreign_keys = ON;

ALTER TABLE users ADD COLUMN password_iterations INTEGER NOT NULL DEFAULT 120000;
ALTER TABLE users ADD COLUMN recovery_hash TEXT;

ALTER TABLE challenges RENAME TO legacy_challenges;
CREATE TABLE challenges (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  difficulty TEXT NOT NULL CHECK(difficulty IN ('Easy','Medium','Hard','Insane')),
  description TEXT NOT NULL,
  evidence TEXT NOT NULL DEFAULT '',
  hint TEXT NOT NULL DEFAULT '',
  points INTEGER NOT NULL CHECK(points BETWEEN 1 AND 10000),
  min_points INTEGER NOT NULL DEFAULT 50 CHECK(min_points BETWEEN 1 AND 10000),
  decay_per_solve INTEGER NOT NULL DEFAULT 0 CHECK(decay_per_solve BETWEEN 0 AND 10000),
  dynamic_flag INTEGER NOT NULL DEFAULT 0 CHECK(dynamic_flag IN (0,1)),
  flag_hash TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  CHECK((dynamic_flag=1 AND flag_hash IS NULL) OR (dynamic_flag=0 AND flag_hash IS NOT NULL))
);

-- Legacy challenge catalogue is retained separately. The new competition
-- catalogue receives new immutable IDs and can evolve without breaking history.
ALTER TABLE solves RENAME TO legacy_solves;
ALTER TABLE attempts RENAME TO legacy_attempts;

CREATE TABLE teams (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  join_code_hash TEXT NOT NULL,
  owner_id TEXT NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE team_members (
  team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('owner','member')),
  joined_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY(team_id,user_id)
);
CREATE INDEX team_members_team_idx ON team_members(team_id);

CREATE TABLE events (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','registration','live','ended')),
  starts_at INTEGER,
  ends_at INTEGER,
  created_by TEXT NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX events_status_idx ON events(status,starts_at);
CREATE TABLE event_teams (
  event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  registered_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY(event_id,team_id)
);

CREATE TABLE event_challenges (
  event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  challenge_id TEXT NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(event_id,challenge_id)
);
CREATE TABLE challenge_team_flags (
  event_id TEXT NOT NULL,
  team_id TEXT NOT NULL,
  challenge_id TEXT NOT NULL,
  flag_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY(event_id,team_id,challenge_id),
  FOREIGN KEY(event_id,team_id) REFERENCES event_teams(event_id,team_id) ON DELETE CASCADE,
  FOREIGN KEY(event_id,challenge_id) REFERENCES event_challenges(event_id,challenge_id) ON DELETE CASCADE
);

CREATE TABLE solves (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL,
  team_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id),
  challenge_id TEXT NOT NULL,
  points INTEGER NOT NULL,
  solved_at INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE(event_id,team_id,challenge_id),
  FOREIGN KEY(event_id,team_id) REFERENCES event_teams(event_id,team_id),
  FOREIGN KEY(event_id,challenge_id) REFERENCES event_challenges(event_id,challenge_id)
);
CREATE INDEX solves_event_team_idx ON solves(event_id,team_id,points);
CREATE INDEX solves_event_time_idx ON solves(event_id,solved_at);
CREATE TABLE attempts (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL,
  team_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id),
  challenge_id TEXT NOT NULL,
  correct INTEGER NOT NULL CHECK(correct IN (0,1)),
  attempted_at INTEGER NOT NULL DEFAULT (unixepoch()),
  FOREIGN KEY(event_id,team_id) REFERENCES event_teams(event_id,team_id),
  FOREIGN KEY(event_id,challenge_id) REFERENCES event_challenges(event_id,challenge_id)
);
CREATE INDEX attempts_event_time_idx ON attempts(event_id,attempted_at);
CREATE INDEX attempts_team_idx ON attempts(team_id,challenge_id);
CREATE INDEX attempts_user_time_v3_idx ON attempts(user_id,attempted_at);

CREATE TABLE audit_logs (
  id TEXT PRIMARY KEY,
  actor_id TEXT REFERENCES users(id),
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX audit_created_idx ON audit_logs(created_at);
CREATE TABLE certificates (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  team_id TEXT NOT NULL REFERENCES teams(id),
  signature_hash TEXT NOT NULL,
  issued_at INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE(user_id,event_id)
);
CREATE INDEX rate_limits_reset_idx ON rate_limits(reset_at);

-- Starter catalogue for the new event engine. Flag hashes are SHA-256 digests;
-- challenge descriptions are training artifacts, not real target instructions.
INSERT INTO challenges
(id,slug,title,category,difficulty,description,evidence,hint,points,min_points,decay_per_solve,dynamic_flag,flag_hash,active)
VALUES
('ch-web-comment','comment-trail','Comment Trail','Web','Easy','Inspect the HTML artifact and identify the deployment token hidden in the markup.','<!doctype html>
<html>
<head><title>Northstar Portal</title></head>
<body>
  <h1>Welcome, operator</h1>
  <!-- deployment note: CTF{comments_are_clues} -->
</body>
</html>','Inspect HTML comments rather than the visible page.',150,75,10,0,'da469e733a00363ff5a484c72aa4d3e4b39096577a26edd2a920972175619967',1),
('ch-crypto-base64','base64-mirage','Base64 Mirage','Cryptography','Easy','Decode the payload. Remember: Base64 is an encoding, not encryption.','Q1RGe2Jhc2U2NF9pc19ub3RfZW5jcnlwdGlvbn0=','Decode the payload and submit the complete token.',175,80,10,0,'4fbf02b63c5c7dd0a8200afa293e613979441271c93b8fff1e034a631193884d',1),
('ch-forensics-hex','metadata-stories','Metadata Tells Stories','Forensics','Medium','Convert the hexadecimal bytes into ASCII and recover the evidence token.','43 54 46 7b 6d 65 74 61 64 61 74 61 5f 74 65 6c 6c 73 5f 73 74 6f 72 69 65 73 7d','Each pair of hex digits is one byte.',225,100,15,0,'53253cb36ad1e75e4e28c04d3dbfc339bde661b5c2ba994a8361f0b8aa67fb89',1),
('ch-reverse-caesar','three-steps-back','Three Steps Back','Reverse Engineering','Medium','Reverse the Caesar shift of the captured output.','FWI{vkliw_wkuhh_wr_wkh_ohiw}','Shift each alphabetic character three positions backward.',250,100,15,0,'8ce668cd508ddfd75513e83133a1225b754e28bbd876a62201d68bd71583cc10',1),
('ch-misc-regex','regex-gate','Regex Gate','Misc','Medium','Identify the line matching the supplied regular expression.','pattern: ^CTF\\{[a-z_]+\\}$\nline 01 status=ok\nline 02 note=CTF{regex_is_a_language}\nline 03 status=ignored','Match the complete line, including braces.',200,90,10,0,'a2d6f5130d26d4d2d78795e9bfe83eeaaba1859395a46af1703eb17b6d08d05d',1),
('ch-web-atbash','trust-the-bytes','Trust the Bytes','Web','Hard','Reverse the Atbash substitution to recover the original token.','XGU{gifhg_gsv_ybgvh_mlg_gsv_mznv}','Map every alphabetic character to its mirror in the alphabet.',300,120,20,0,'48f62971b879ccc78b2e0751d660296b6a216cb93456ef0f153e85cf5c230235',1);
