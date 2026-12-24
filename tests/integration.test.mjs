import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import worker from '../worker/src/index.js';

class Prepared {
  constructor(db, sql) { this.db=db; this.sql=sql; this.params=[]; }
  bind(...params) { this.params=params; return this; }
  async first() { return this.db.prepare(this.sql).get(...this.params) || null; }
  async all() { return { results:this.db.prepare(this.sql).all(...this.params) }; }
  async run() { const r=this.db.prepare(this.sql).run(...this.params); return { meta:{changes:Number(r.changes),last_row_id:Number(r.lastInsertRowid||0)} }; }
}
class FakeD1 {
  constructor() { this.sqlite=new DatabaseSync(':memory:'); this.sqlite.exec('PRAGMA foreign_keys=ON'); }
  prepare(sql) { return new Prepared(this.sqlite,sql); }
  async batch(items) {
    this.sqlite.exec('BEGIN IMMEDIATE');
    try { const out=[]; for(const item of items){ const r=this.sqlite.prepare(item.sql).run(...item.params); out.push({meta:{changes:Number(r.changes),last_row_id:Number(r.lastInsertRowid||0)}}); } this.sqlite.exec('COMMIT'); return out; }
    catch(e){ this.sqlite.exec('ROLLBACK'); throw e; }
  }
  migrate() {
    for(const file of fs.readdirSync(new URL('../worker/migrations/',import.meta.url)).filter(x=>x.endsWith('.sql')).sort())
      this.sqlite.exec(fs.readFileSync(new URL(`../worker/migrations/${file}`,import.meta.url),'utf8'));
  }
}

const db=new FakeD1(); db.migrate();
const env={DB:db,ALLOWED_ORIGINS:'https://arena.example',SESSION_TTL_HOURS:'12',ADMIN_USER_IDS:'',CHALLENGE_RUNNER_SECRET:'runner-secret-for-integration-tests',CERTIFICATE_SECRET:'certificate-secret-for-integration-tests'};
async function call(method,path,body,token,origin='https://arena.example') {
  const headers={}; if(body!==undefined)headers['content-type']='application/json'; if(token){ if(path.startsWith('/api/internal/')) headers.authorization=`Bearer ${token}`; else headers.cookie=`__Host-cf_session=${token}`; } if(origin)headers.origin=origin;
  const req=new Request(`https://api.example${path}`,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});
  const res=await worker.fetch(req,env); const data=await res.json().catch(()=>({})); return {status:res.status,data,headers:res.headers};
}

let adminToken='', adminId='', teamId='', eventId='', eventSlug='integration-event', userTwoToken='', recoveryCode='', userTwoRecovery='';
test('registers an administrator and creates session plus one-time recovery code',async()=>{
  const r=await call('POST','/api/register',{handle:'admin',password:'strong-password-one-2026'});
  assert.equal(r.status,201); assert.equal(r.data.token,undefined); assert.match(r.data.recoveryCode,/^CF-REC-/);
  const cookie=r.headers.get('set-cookie')||''; assert.match(cookie,/__Host-cf_session=[A-Za-z0-9_-]{40,}; Path=\/;.*HttpOnly; SameSite=Strict/);
  adminToken=cookie.match(/__Host-cf_session=([^;]+)/)[1];adminId=r.data.user.id;env.ADMIN_USER_IDS=adminId;recoveryCode=r.data.recoveryCode;
  const userRow=await db.prepare('SELECT password_iterations FROM users WHERE id=?').bind(adminId).first();assert.equal(userRow.password_iterations,600000);
  const me=await call('GET','/api/me',undefined,adminToken);assert.equal(me.status,200);assert.equal(me.data.isAdmin,true);
});

test('blocks disallowed origins, missing mutation origins and legacy bearer sessions',async()=>{
  const blocked=await call('GET','/api/events',undefined,undefined,'https://evil.example');assert.equal(blocked.status,403);
  const noOrigin=await call('POST','/api/register',{handle:'missingorigin',password:'strong-password-with-15'},undefined,false);assert.equal(noOrigin.status,403);
  const legacy=await worker.fetch(new Request('https://api.example/api/me',{headers:{authorization:'Bearer '+'A'.repeat(48)}}),env);assert.equal(legacy.status,401);
  const r=await call('POST','/api/register',{handle:'participant',password:'strong-password-two-2026'});assert.equal(r.status,201);userTwoToken=(r.headers.get('set-cookie')||'').match(/__Host-cf_session=([^;]+)/)[1];userTwoRecovery=r.data.recoveryCode;
  const denied=await call('GET','/api/admin/overview',undefined,userTwoToken);assert.equal(denied.status,403);
  const users=await call('GET','/api/admin/users',undefined,adminToken);assert.equal(users.status,200);
  const self=users.data.users.find(x=>x.handle==='admin');assert.equal(self.is_self,true);
  const participant=users.data.users.find(x=>x.handle==='participant');assert.equal(participant.is_self,false);
  const selfDisable=await call('PATCH',`/api/admin/users/${adminId}/disabled`,{disabled:true},adminToken);assert.equal(selfDisable.status,409);
  const disable=await call('PATCH',`/api/admin/users/${participant.id}/disabled`,{disabled:true},adminToken);assert.equal(disable.status,200);
  const revoked=await call('GET','/api/me',undefined,userTwoToken);assert.equal(revoked.status,401);
  const enable=await call('PATCH',`/api/admin/users/${participant.id}/disabled`,{disabled:false},adminToken);assert.equal(enable.status,200);
  const relogin=await call('POST','/api/login',{handle:'participant',password:'strong-password-two-2026'});assert.equal(relogin.status,200);userTwoToken=(relogin.headers.get('set-cookie')||'').match(/__Host-cf_session=([^;]+)/)[1];
});

test('creates event and challenge catalogue entry, registers team and runs the solve flow',async()=>{
  const ev=await call('POST','/api/admin/events',{name:'Integration Event',slug:eventSlug,description:'Local backend test',status:'registration'},adminToken);
  assert.equal(ev.status,201);eventId=ev.data.event.id;
  const ch=await call('POST','/api/admin/events/'+eventId+'/challenges',{challengeSlug:'comment-trail'},adminToken);
  assert.equal(ch.status,201);
  const team=await call('POST','/api/teams',{name:'Red Team'},adminToken);assert.equal(team.status,201);teamId=team.data.team.id;
  const reg=await call('POST',`/api/events/${eventSlug}/register`,{},adminToken);assert.equal(reg.status,200);
  const live=await call('PATCH',`/api/admin/events/${eventId}/status`,{status:'live'},adminToken);assert.equal(live.status,200);
  const list=await call('GET',`/api/events/${eventSlug}/challenges`,undefined,adminToken);assert.equal(list.status,200);
  assert.equal(list.data.challenges.length,1);assert.ok(!('flag_hash' in list.data.challenges[0]));
  const wrong=await call('POST',`/api/events/${eventSlug}/solve`,{challengeSlug:'comment-trail',flag:'CTF{wrong}'},adminToken);assert.equal(wrong.data.correct,false);
  const correct=await call('POST',`/api/events/${eventSlug}/solve`,{challengeSlug:'comment-trail',flag:'CTF{comments_are_clues}'},adminToken);assert.equal(correct.data.correct,true);assert.equal(correct.data.points,150);
  const repeat=await call('POST',`/api/events/${eventSlug}/solve`,{challengeSlug:'comment-trail',flag:'CTF{comments_are_clues}'},adminToken);assert.equal(repeat.data.alreadySolved,true);
  const board=await call('GET',`/api/leaderboard?event=${eventSlug}`);assert.equal(board.data.entries[0].points,150);
});

test('supports team invitations, membership transfer and dynamic per-team flag validation',async()=>{
  // Participant leaves a temporary solo team, then joins the event team.
  const temp=await call('POST','/api/teams',{name:'Temp Squad'},userTwoToken);assert.equal(temp.status,201);
  const leave=await call('POST','/api/teams/leave',{},userTwoToken);assert.equal(leave.status,200);
  const join=await call('POST','/api/teams/join',{joinCode: (await call('POST','/api/teams/rotate-code',{},adminToken)).data.joinCode},userTwoToken);
  // rotateCode invalidates the original create code; the owner-issued new code remains valid.
  assert.equal(join.status,200);
  const transfer=await call('POST','/api/teams/transfer',{handle:'participant'},adminToken);assert.equal(transfer.status,200);
  const dynamic=await call('POST','/api/admin/challenges',{title:'Dynamic Team Flag',slug:'dynamic-team-flag',category:'Pwn',difficulty:'Hard',points:100,minPoints:50,decayPerSolve:5,dynamicFlag:true,description:'A test dynamic flag challenge.',evidence:'Instance-provided flag.' ,eventId},adminToken);
  assert.equal(dynamic.status,201);
  const issue=await call('POST','/api/internal/flags/issue',{eventSlug,challengeSlug:'dynamic-team-flag',teamId},env.CHALLENGE_RUNNER_SECRET);
  assert.equal(issue.status,200);assert.match(issue.data.flag,/^CF\{.+\}$/);
  const deniedIssue=await call('POST','/api/internal/flags/issue',{eventSlug,challengeSlug:'dynamic-team-flag',teamId},'wrong-secret');assert.equal(deniedIssue.status,403);
  const solve=await call('POST',`/api/events/${eventSlug}/solve`,{challengeSlug:'dynamic-team-flag',flag:issue.data.flag},userTwoToken);assert.equal(solve.data.correct,true);assert.equal(solve.data.points,100);
});

test('issues and verifies signed certificates; account recovery revokes old sessions',async()=>{
  const issued=await call('POST',`/api/admin/events/${eventId}/issue-certificates`,{},adminToken);assert.equal(issued.status,200);assert.ok(issued.data.issued>=1);
  const me=await call('GET','/api/me',undefined,adminToken);assert.ok(me.data.certificates.length>=1);
  const cert=me.data.certificates[0];const verified=await call('GET',`/api/certificates/${cert.id}?sig=${encodeURIComponent(cert.signature_hash)}`);assert.equal(verified.status,200);assert.equal(verified.data.certificate.verified,true);
  const recoveryBody={handle:'participant',recoveryCode:userTwoRecovery,newPassword:'new-strong-password-2026'};
  const replayResults=await Promise.all([call('POST','/api/recover',recoveryBody),call('POST','/api/recover',recoveryBody)]);
  const recover=replayResults.find(item=>item.status===200);
  assert.ok(recover);assert.equal(replayResults.filter(item=>item.status===401).length,1);assert.match(recover.data.recoveryCode,/^CF-REC-/);
  const revoked=await call('GET','/api/me',undefined,userTwoToken);assert.equal(revoked.status,401);
  const login=await call('POST','/api/login',{handle:'participant',password:'new-strong-password-2026'});assert.equal(login.status,200);
});

test('registration endpoint emits security headers and health route is available',async()=>{
  const h=await call('GET','/api/health');assert.equal(h.status,200);assert.equal(h.data.version,'1.1.0');
  assert.equal(h.headers.get('x-content-type-options'),'nosniff');assert.ok(h.headers.get('strict-transport-security'));
});
