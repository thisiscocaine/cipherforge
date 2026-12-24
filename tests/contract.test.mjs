import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const worker = fs.readFileSync(new URL('../worker/src/index.js', import.meta.url), 'utf8');
const schema = fs.readFileSync(new URL('../worker/migrations/0003_hybrid_platform.sql', import.meta.url), 'utf8');

test('server-side account, team, event and scoring routes exist', () => {
  for (const route of ['/api/register', '/api/login', '/api/recover', '/api/teams/join', '/api/teams/transfer', '/api/events', '/api/leaderboard', '/api/admin/users']) {
    assert.ok(worker.includes(route), `missing route ${route}`);
  }
});

test('privileged routes require administrator and runner secrets', () => {
  assert.ok(worker.includes('ADMIN_USER_IDS'));
  assert.ok(worker.includes('CHALLENGE_RUNNER_SECRET'));
  assert.ok(worker.includes('CERTIFICATE_SECRET'));
});

test('database prevents duplicate team solves and duplicate team membership', () => {
  assert.match(schema, /user_id TEXT NOT NULL UNIQUE REFERENCES users\(id\)/);
  assert.match(schema, /UNIQUE\(event_id,team_id,challenge_id\)/);
});

test('public challenge metadata query does not select flag_hash', () => {
  const publicQuery = worker.match(/const challengesMatch[\s\S]*?return response\(\{ challenges:/)?.[0] || '';
  assert.ok(publicQuery.includes('dynamic_flag'));
  assert.ok(!publicQuery.includes('flag_hash'));
});

test('browser notes vault uses AES-GCM and PBKDF2 without API calls', () => {
  const vault = fs.readFileSync(new URL('../site/js/vault.js', import.meta.url), 'utf8');
  assert.ok(vault.includes('AES-GCM'));
  assert.ok(vault.includes('PBKDF2'));
  assert.ok(!vault.includes('fetch('));
});

test('admin dashboard declares the query-all helper used by its controls', () => {
  const admin = fs.readFileSync(new URL('../site/js/admin.js', import.meta.url), 'utf8');
  assert.ok(admin.includes('$$=s=>[...document.querySelectorAll(s)]'));
});


test('browser authentication uses HttpOnly cookies and strict Origin validation', () => {
  assert.ok(worker.includes("const SESSION_COOKIE = '__Host-cf_session'"));
  assert.ok(worker.includes('HttpOnly; SameSite=Strict'));
  assert.ok(worker.includes('Request origin is not allowed.'));
  const api = fs.readFileSync(new URL('../site/js/api.js', import.meta.url), 'utf8');
  assert.ok(api.includes("credentials: 'include'"));
  assert.ok(!api.includes('localStorage'));
  assert.ok(!api.includes('sessionStorage'));
});

test('new local vault records use 600,000 PBKDF2 iterations and keep legacy import support', () => {
  const vault = fs.readFileSync(new URL('../site/js/vault.js', import.meta.url), 'utf8');
  const page = fs.readFileSync(new URL('../site/vault.html', import.meta.url), 'utf8');
  assert.match(vault, /ITERATIONS=600000/);
  assert.match(vault, /record\.iterations<100000/);
  assert.match(vault, /record\.iterations>1000000/);
  assert.match(page, /minlength="15"/);
});

test('password hashing uses OWASP-aligned PBKDF2 setting for new accounts', () => {
  assert.ok(worker.includes('const PASSWORD_ITERATIONS = 600000'));
  assert.ok(worker.includes('UPDATE users SET password_salt=?,password_hash=?,password_iterations=?'));
});

test('WASM lab has bounded disposable worker execution', () => {
  const lab = fs.readFileSync(new URL('../site/js/wasm-lab.js', import.meta.url), 'utf8');
  const wasmWorker = fs.readFileSync(new URL('../site/js/wasm-worker.js', import.meta.url), 'utf8');
  assert.ok(lab.includes('new Worker'));
  assert.ok(lab.includes('2500'));
  assert.ok(wasmWorker.includes('maximumPages > 256'));
  assert.ok(wasmWorker.includes('sectionId === 8'));
  assert.ok(wasmWorker.includes('sectionId === 4'));
});
