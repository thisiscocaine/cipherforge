from pathlib import Path
import hashlib
import sqlite3
from html.parser import HTMLParser

ROOT = Path(__file__).resolve().parents[1]

class AssetParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.assets=[]
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        for key in ('src','href'):
            value=a.get(key,'')
            if value.startswith('/') and not value.startswith('//'):
                self.assets.append(value)

# Parse and execute every migration in order using SQLite.
db=sqlite3.connect(':memory:')
for migration in sorted((ROOT/'worker/migrations').glob('*.sql')):
    db.executescript(migration.read_text())
rows=db.execute('SELECT slug,flag_hash,dynamic_flag FROM challenges ORDER BY slug').fetchall()
assert len(rows)==6, f'expected 6 current seed challenges, got {len(rows)}'
legacy_count=db.execute('SELECT COUNT(*) FROM legacy_challenges').fetchone()[0]
assert legacy_count==6, f'expected 6 preserved v0.2 catalogue rows, got {legacy_count}'
for slug,digest,dynamic in rows:
    assert len(digest)==64 and all(c in '0123456789abcdef' for c in digest), (slug,digest)
    assert dynamic==0, (slug,dynamic)

expected={
 'comment-trail':'CTF{comments_are_clues}',
 'base64-mirage':'CTF{base64_is_not_encryption}',
 'metadata-stories':'CTF{metadata_tells_stories}',
 'three-steps-back':'CTF{shift_three_to_the_left}',
 'regex-gate':'CTF{regex_is_a_language}',
 'trust-the-bytes':'CTF{trust_the_bytes_not_the_name}',
}
for slug,flag in expected.items():
    digest=db.execute('SELECT flag_hash FROM challenges WHERE slug=?',(slug,)).fetchone()[0]
    assert hashlib.sha256(flag.encode()).hexdigest()==digest, f'wrong hash for {slug}'

# Validate every local root-relative asset reference.
for html in (ROOT/'site').glob('*.html'):
    parser=AssetParser(); parser.feed(html.read_text())
    for ref in parser.assets:
        target=ROOT/'site'/ref.lstrip('/')
        assert target.exists(), f'{html.name} references missing {ref}'

# Exercise relational constraints used by team/event score records.
db.execute("INSERT INTO users(id,handle,password_salt,password_hash) VALUES('u1','alpha','salt','hash')")
db.execute("INSERT INTO teams(id,name,slug,join_code_hash,owner_id) VALUES('t1','Alpha','alpha-team','hash','u1')")
db.execute("INSERT INTO team_members(team_id,user_id,role) VALUES('t1','u1','owner')")
db.execute("INSERT INTO events(id,slug,name,description,status,created_by) VALUES('e1','test-event','Test Event','test','live','u1')")
db.execute("INSERT INTO event_teams(event_id,team_id) VALUES('e1','t1')")
db.execute("INSERT INTO event_challenges(event_id,challenge_id) VALUES('e1','ch-web-comment')")
db.execute("INSERT INTO solves(id,event_id,team_id,user_id,challenge_id,points) VALUES('s1','e1','t1','u1','ch-web-comment',150)")
try:
    db.execute("INSERT INTO solves(id,event_id,team_id,user_id,challenge_id,points) VALUES('s2','e1','t1','u1','ch-web-comment',150)")
    raise AssertionError('duplicate solve constraint did not fire')
except sqlite3.IntegrityError:
    pass

# The database trigger enforces the six-member limit even if API checks race.
for index in range(2, 7):
    uid=f'u{index}'
    db.execute('INSERT INTO users(id,handle,password_salt,password_hash) VALUES(?,?,?,?)',(uid,f'user{index}','salt','hash'))
    db.execute('INSERT INTO team_members(team_id,user_id,role) VALUES(?,?,?)',('t1',uid,'member'))
db.execute("INSERT INTO users(id,handle,password_salt,password_hash) VALUES('u7','user7','salt','hash')")
try:
    db.execute("INSERT INTO team_members(team_id,user_id,role) VALUES('t1','u7','member')")
    raise AssertionError('six-member database limit trigger did not fire')
except sqlite3.IntegrityError:
    pass

# A team cannot have two owner-role rows.
db.execute("INSERT INTO teams(id,name,slug,join_code_hash,owner_id) VALUES('t2','Beta','beta-team','hash2','u7')")
db.execute("INSERT INTO team_members(team_id,user_id,role) VALUES('t2','u7','owner')")
db.execute("INSERT INTO users(id,handle,password_salt,password_hash) VALUES('u8','user8','salt','hash')")
try:
    db.execute("INSERT INTO team_members(team_id,user_id,role) VALUES('t2','u8','owner')")
    raise AssertionError('one-owner unique index did not fire')
except sqlite3.IntegrityError:
    pass

worker=(ROOT/'worker/src/index.js').read_text()
assert "SELECT c.id,c.slug,c.title,c.category,c.difficulty,c.description,c.evidence,c.hint,c.points" in worker
assert "flag_hash" in worker and "CHALLENGE_RUNNER_SECRET" in worker
assert "ADMIN_USER_IDS" in worker and "CERTIFICATE_SECRET" in worker
print('CipherForge project validation: PASS')
print('Migrations:', len(list((ROOT/'worker/migrations').glob('*.sql'))))
print('Current seed challenges:', len(rows))
print('Preserved v0.2 challenges:', legacy_count)
print('HTML asset references: PASS')
print('Unique team solve constraint: PASS')
assert db.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name='team_member_limit_before_insert'").fetchone()
print('Database-enforced team member cap: PASS')

# Regression-test an in-place upgrade of an existing v0.2 database.
legacy_db=sqlite3.connect(':memory:')
legacy_db.execute('PRAGMA foreign_keys=ON')
legacy_db.executescript((ROOT/'worker/migrations/0001_init.sql').read_text())
legacy_db.executescript((ROOT/'worker/migrations/0002_seed_challenges.sql').read_text())
legacy_db.execute("INSERT INTO users(id,handle,password_salt,password_hash) VALUES('old-user','olduser','salt','old-hash')")
legacy_db.execute("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES('old-session','old-user',9999999999,1)")
legacy_db.execute("INSERT INTO solves(id,user_id,challenge_id,points) VALUES('old-solve','old-user','web-comment',150)")
legacy_db.execute("INSERT INTO attempts(id,user_id,challenge_id,correct,attempted_at) VALUES('old-attempt','old-user','web-comment',1,1)")
legacy_db.commit()
legacy_db.executescript((ROOT/'worker/migrations/0003_hybrid_platform.sql').read_text())
assert legacy_db.execute("SELECT COUNT(*) FROM users WHERE id='old-user'").fetchone()[0]==1
assert legacy_db.execute("SELECT COUNT(*) FROM sessions WHERE token_hash='old-session'").fetchone()[0]==1
assert legacy_db.execute("SELECT COUNT(*) FROM legacy_solves WHERE id='old-solve'").fetchone()[0]==1
assert legacy_db.execute("SELECT COUNT(*) FROM legacy_attempts WHERE id='old-attempt'").fetchone()[0]==1
assert legacy_db.execute("SELECT COUNT(*) FROM sessions WHERE token_hash='old-session'").fetchone()[0]==1
legacy_db.executescript((ROOT/'worker/migrations/0004_security_hardening.sql').read_text())
assert legacy_db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]==0
assert not legacy_db.execute('PRAGMA foreign_key_check').fetchall()
print('v0.2 in-place upgrade preservation: PASS')
print('Pre-v1.1 session revocation: PASS')
