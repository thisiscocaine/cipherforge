const enc = new TextEncoder();
const now = () => Math.floor(Date.now() / 1000);
const hex = (bytes) => [...new Uint8Array(bytes)].map((x) => x.toString(16).padStart(2, '0')).join('');
const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
const randomHex = (length = 16) => hex(crypto.getRandomValues(new Uint8Array(length)));
const sha256 = async (value) => hex(await crypto.subtle.digest('SHA-256', enc.encode(value)));
function equal(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function response(data, status = 200, corsHeaders = {}) {
  return new Response(JSON.stringify(data), { status, headers: {
    'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store',
    'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
    'x-frame-options': 'DENY', 'strict-transport-security': 'max-age=31536000; includeSubDomains', 'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    ...corsHeaders
  }});
}
const fail = (message, status = 400, headers = {}) => response({ error: message }, status, headers);
function allowedOrigins(env) {
  return String(env.ALLOWED_ORIGINS || '').split(',').map((x) => x.trim()).filter(Boolean);
}
function corsHeaders(request, env) {
  const origin = request.headers.get('Origin');
  if (!origin) return {};
  if (!allowedOrigins(env).includes(origin)) return null;
  return {
    'access-control-allow-origin': origin,
    'access-control-allow-credentials': 'true',
    'access-control-allow-methods': 'GET,POST,PATCH,OPTIONS',
    'access-control-allow-headers': 'Content-Type',
    'access-control-max-age': '600',
    'vary': 'Origin'
  };
}
async function readBody(request, maxBytes = 16384) {
  const contentType = request.headers.get('content-type') || '';
  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) throw new Error('Content-Type must be application/json.');
  const declaredLength = Number(request.headers.get('content-length') || 0);
  if (declaredLength > maxBytes) throw new Error('Request body is too large.');
  if (!request.body) return {};
  const reader = request.body.getReader();
  const chunks = []; let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('Request body too large.');
        throw new Error('Request body is too large.');
      }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(total); let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch { throw new Error('Invalid JSON body.'); }
  try { return JSON.parse(text || '{}'); } catch { throw new Error('Invalid JSON body.'); }
}
async function rateLimit(env, bucket, max, seconds) {
  const t = now(), window = Math.floor(t / seconds), key = `${await sha256(bucket)}:${window}`, reset = (window + 1) * seconds;
  // A single UPSERT+RETURNING makes each increment atomic under concurrent traffic.
  const row = await env.DB.prepare('INSERT INTO rate_limits(bucket,count,reset_at) VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET count=count+1,reset_at=excluded.reset_at RETURNING count')
    .bind(key, reset).first();
  // Best-effort bounded cleanup. The rate-limit decision does not depend on this task.
  if (Math.random() < 0.02) await env.DB.prepare('DELETE FROM rate_limits WHERE reset_at<?').bind(t).run();
  return (row?.count || 0) <= max;
}
const PASSWORD_ITERATIONS = 600000;
const LEGACY_PASSWORD_ITERATIONS = 120000;
const DUMMY_PASSWORD_SALT = 'AAAAAAAAAAAAAAAAAAAAAA==';
const DUMMY_PASSWORD_HASH = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const SESSION_COOKIE = '__Host-cf_session';
async function derivePassword(password, salt, iterations = PASSWORD_ITERATIONS) {
  const rounds = Math.max(LEGACY_PASSWORD_ITERATIONS, Math.min(1000000, Number(iterations) || PASSWORD_ITERATIONS));
  const material = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: Uint8Array.from(atob(salt), (c) => c.charCodeAt(0)), iterations: rounds }, material, 256);
  return b64url(bits);
}
function randomToken(bytes = 32) { return b64url(crypto.getRandomValues(new Uint8Array(bytes))); }
function getCookie(request, name) {
  const prefix = `${name}=`;
  for (const part of (request.headers.get('Cookie') || '').split(';')) {
    const item = part.trim();
    if (item.startsWith(prefix)) return item.slice(prefix.length);
  }
  return '';
}
function sessionCookie(token, expiresAt) {
  const maxAge = Math.max(0, expiresAt - now());
  return `${SESSION_COOKIE}=${token}; Path=/; Max-Age=${maxAge}; Secure; HttpOnly; SameSite=Strict`;
}
function clearSessionCookie() {
  return `${SESSION_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict`;
}
async function createSession(env, userId) {
  const token = randomToken(32), created = now(), hours = Math.max(1, Math.min(12, Number(env.SESSION_TTL_HOURS || 12))), expires = created + hours * 3600;
  await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)').bind(await sha256(token), userId, expires, created).run();
  if (Math.random() < 0.02) await env.DB.prepare('DELETE FROM sessions WHERE expires_at<?').bind(created).run();
  return { token, expiresAt: expires };
}
async function authenticate(request, env) {
  const token = getCookie(request, SESSION_COOKIE);
  if (!/^[A-Za-z0-9_-]{40,128}$/.test(token)) return null;
  return await env.DB.prepare('SELECT u.id,u.handle FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.disabled=0').bind(await sha256(token), now()).first();
}
async function requireAdmin(user, env) {
  if (!user) return false;
  const ids = String(env.ADMIN_USER_IDS || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean);
  return ids.includes(String(user.id).toLowerCase());
}
async function audit(env, actor, action, entityType, entityId = null, details = {}) {
  await env.DB.prepare('INSERT INTO audit_logs(id,actor_id,action,entity_type,entity_id,details_json,created_at) VALUES(?,?,?,?,?,?,?)')
    .bind(randomHex(12), actor?.id || null, action, entityType, entityId, JSON.stringify(details), now()).run();
}
function validSlug(value) { return /^[a-z0-9]+(?:-[a-z0-9]+){0,7}$/.test(value) && value.length <= 64; }
function parseDate(value) { if (!value) return null; const n = Math.floor(Date.parse(value) / 1000); return Number.isFinite(n) ? n : null; }
async function hmac(secret, message) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(await crypto.subtle.sign('HMAC', key, enc.encode(message)));
}
async function getTeam(env, userId) {
  return await env.DB.prepare(`SELECT t.id,t.name,t.slug,tm.role,t.owner_id,t.created_at,
    (SELECT COUNT(*) FROM team_members m WHERE m.team_id=t.id) AS member_count
    FROM team_members tm JOIN teams t ON t.id=tm.team_id WHERE tm.user_id=?`).bind(userId).first();
}
async function eventBySlug(env, slug) {
  return await env.DB.prepare('SELECT * FROM events WHERE slug=?').bind(slug).first();
}
async function isRegistered(env, eventId, teamId) {
  return !!(await env.DB.prepare('SELECT 1 AS yes FROM event_teams WHERE event_id=? AND team_id=?').bind(eventId, teamId).first());
}
async function issueDynamicFlag(env, event, teamId, challenge) {
  if (!env.CHALLENGE_RUNNER_SECRET) throw new Error('Challenge runner secret is not configured.');
  const raw = await hmac(env.CHALLENGE_RUNNER_SECRET, `${event.id}:${teamId}:${challenge.id}`);
  const flag = `CF{${raw}}`, digest = await sha256(flag);
  await env.DB.prepare('INSERT OR IGNORE INTO challenge_team_flags(event_id,team_id,challenge_id,flag_hash,created_at) VALUES(?,?,?,?,?)')
    .bind(event.id, teamId, challenge.id, digest, now()).run();
  return flag;
}
async function handle(request, env) {
  const cors = corsHeaders(request, env);
  if (cors === null) return fail('Origin is not allowed.', 403);
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors || {} });
  const url = new URL(request.url), path = url.pathname.replace(/\/$/, '') || '/', ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const unsafeMethod = !['GET', 'HEAD'].includes(request.method);
  if (unsafeMethod && !path.startsWith('/api/internal/')) {
    const origin = request.headers.get('Origin');
    const fetchSite = request.headers.get('Sec-Fetch-Site');
    if (!origin || !allowedOrigins(env).includes(origin) || fetchSite === 'cross-site') return fail('Request origin is not allowed.', 403, cors || {});
  }
  if (request.method === 'GET' && path === '/api/health') return response({ ok: true, service: 'CipherForge API', version: '1.1.0', time: now() }, 200, cors || {});

  if (path === '/api/register' && request.method === 'POST') {
    if (!(await rateLimit(env, `register:${ip}`, 5, 3600))) return fail('Registration rate limit reached.', 429, cors || {});
    const body = await readBody(request), handle = String(body.handle || '').trim(), password = String(body.password || '');
    if (!/^[A-Za-z0-9_-]{3,20}$/.test(handle) || Array.from(password).length < 15 || Array.from(password).length > 128 || enc.encode(password).length > 512) return fail('Use a 3–20 character handle and a 15–128 character password.', 400, cors || {});
    const id = randomHex(16), salt = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))), recoveryCode = `CF-REC-${randomToken(24)}`;
    const hash = await derivePassword(password, salt);
    try {
      await env.DB.prepare('INSERT INTO users(id,handle,password_salt,password_hash,password_iterations,recovery_hash) VALUES(?,?,?,?,600000,?)')
        .bind(id, handle, salt, hash, await sha256(recoveryCode)).run();
    } catch { return fail('That handle is unavailable.', 409, cors || {}); }
    const session = await createSession(env, id); await audit(env, { id }, 'user.register', 'user', id);
    return response({ user: { id, handle }, recoveryCode, expiresAt: session.expiresAt }, 201, { ...(cors || {}), 'set-cookie': sessionCookie(session.token, session.expiresAt) });
  }
  if (path === '/api/login' && request.method === 'POST') {
    const body = await readBody(request), handle = String(body.handle || '').trim(), password = String(body.password || '');
    if (handle.length > 20 || !password || Array.from(password).length > 128 || enc.encode(password).length > 512) return fail('Invalid handle or password.', 401, cors || {});
    const ipAllowed = await rateLimit(env, `login-ip:${ip}`, 12, 900);
    const accountAllowed = await rateLimit(env, `login-account:${handle.toLowerCase()}`, 5, 900);
    if (!ipAllowed || !accountAllowed) return fail('Too many login attempts. Try again later.', 429, cors || {});
    const user = await env.DB.prepare('SELECT id,handle,password_salt,password_hash,password_iterations FROM users WHERE handle=? COLLATE NOCASE AND disabled=0').bind(handle).first();
    const salt = user?.password_salt || DUMMY_PASSWORD_SALT;
    const expected = user?.password_hash || DUMMY_PASSWORD_HASH;
    const actual = await derivePassword(password, salt, user?.password_iterations || PASSWORD_ITERATIONS);
    if (!user || !equal(actual, expected)) return fail('Invalid handle or password.', 401, cors || {});
    if ((Number(user.password_iterations) || LEGACY_PASSWORD_ITERATIONS) < PASSWORD_ITERATIONS) {
      const newSalt = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));
      const newHash = await derivePassword(password, newSalt, PASSWORD_ITERATIONS);
      await env.DB.prepare('UPDATE users SET password_salt=?,password_hash=?,password_iterations=? WHERE id=?')
        .bind(newSalt, newHash, PASSWORD_ITERATIONS, user.id).run();
      await audit(env, { id: user.id }, 'user.password_rehashed', 'user', user.id, { iterations: PASSWORD_ITERATIONS });
    }
    const session = await createSession(env, user.id); await audit(env, { id: user.id }, 'user.login', 'user', user.id);
    return response({ user: { id: user.id, handle: user.handle }, expiresAt: session.expiresAt }, 200, { ...(cors || {}), 'set-cookie': sessionCookie(session.token, session.expiresAt) });
  }
  if (path === '/api/recover' && request.method === 'POST') {
    if (!(await rateLimit(env, `recover-ip:${ip}`, 4, 3600))) return fail('Recovery rate limit reached.', 429, cors || {});
    const body = await readBody(request), handle = String(body.handle || '').trim(), code = String(body.recoveryCode || ''), password = String(body.newPassword || '');
    if (Array.from(password).length < 15 || Array.from(password).length > 128 || enc.encode(password).length > 512 || code.length < 32 || code.length > 128) return fail('Recovery details are invalid.', 400, cors || {});
    if (!(await rateLimit(env, `recover-account:${handle.toLowerCase()}`, 5, 3600))) return fail('Recovery rate limit reached.', 429, cors || {});
    const user = await env.DB.prepare('SELECT id,handle,recovery_hash FROM users WHERE handle=? COLLATE NOCASE AND disabled=0').bind(handle).first();
    const suppliedRecoveryHash = await sha256(code);
    if (!user?.recovery_hash || !equal(suppliedRecoveryHash, user.recovery_hash)) return fail('Invalid recovery details.', 401, cors || {});
    const salt = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))), hash = await derivePassword(password, salt), newRecovery = `CF-REC-${randomToken(24)}`;
    // Consume the recovery code atomically: concurrent replays cannot both reset the account.
    const changed = await env.DB.prepare('UPDATE users SET password_salt=?,password_hash=?,password_iterations=600000,recovery_hash=? WHERE id=? AND recovery_hash=? AND disabled=0')
      .bind(salt, hash, await sha256(newRecovery), user.id, user.recovery_hash).run();
    if (!changed.meta?.changes) return fail('Invalid recovery details.', 401, cors || {});
    await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(user.id).run(); await audit(env, { id: user.id }, 'user.password_recovered', 'user', user.id);
    return response({ ok: true, recoveryCode: newRecovery, message: 'Password changed. All previous sessions were revoked.' }, 200, { ...(cors || {}), 'set-cookie': clearSessionCookie() });
  }
  if (path === '/api/logout' && request.method === 'POST') {
    const token = getCookie(request, SESSION_COOKIE);
    if (/^[A-Za-z0-9_-]{40,128}$/.test(token)) await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await sha256(token)).run();
    return response({ ok: true }, 200, { ...(cors || {}), 'set-cookie': clearSessionCookie() });
  }
  if (path === '/api/me' && request.method === 'GET') {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    const team = await getTeam(env, user.id);
    const score = await env.DB.prepare(`SELECT COALESCE(SUM(s.points),0) AS points,COUNT(s.id) AS solves,
      COUNT(DISTINCT s.event_id) AS events FROM solves s JOIN team_members tm ON tm.team_id=s.team_id WHERE tm.user_id=?`).bind(user.id).first();
    const certificates = await env.DB.prepare(`SELECT c.id,c.signature_hash,e.name AS event_name,c.issued_at FROM certificates c JOIN events e ON e.id=c.event_id WHERE c.user_id=? ORDER BY c.issued_at DESC`).bind(user.id).all();
    return response({ user, team, stats: score, certificates: certificates.results || [], isAdmin: await requireAdmin(user, env) }, 200, cors || {});
  }

  if (path === '/api/teams' && request.method === 'GET') {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    const team = await getTeam(env, user.id);
    if (!team) return response({ team: null, members: [] }, 200, cors || {});
    const members = await env.DB.prepare(`SELECT u.handle,tm.role,tm.joined_at FROM team_members tm JOIN users u ON u.id=tm.user_id WHERE tm.team_id=? ORDER BY CASE tm.role WHEN 'owner' THEN 0 ELSE 1 END,tm.joined_at`).bind(team.id).all();
    return response({ team, members: members.results || [] }, 200, cors || {});
  }
  if (path === '/api/teams' && request.method === 'POST') {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    const body = await readBody(request), name = String(body.name || '').trim();
    if (name.length < 3 || name.length > 32) return fail('Team name must be 3–32 characters.', 400, cors || {});
    if (await getTeam(env, user.id)) return fail('You already belong to a team. Leave it before creating another.', 409, cors || {});
    const id = randomHex(16), code = `CF-JOIN-${randomToken(9)}`, slugBase = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 32) || 'team', slug = `${slugBase}-${randomHex(3)}`;
    try {
      await env.DB.batch([
        env.DB.prepare('INSERT INTO teams(id,name,slug,join_code_hash,owner_id) VALUES(?,?,?,?,?)').bind(id, name, slug, await sha256(code), user.id),
        env.DB.prepare("INSERT INTO team_members(team_id,user_id,role) VALUES(?,?,'owner')").bind(id, user.id)
      ]);
    } catch { return fail('Could not create team. Please retry.', 409, cors || {}); }
    await audit(env, user, 'team.create', 'team', id); return response({ team: { id, name, slug, role: 'owner' }, joinCode: code }, 201, cors || {});
  }
  if (path === '/api/teams/join' && request.method === 'POST') {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    if (!(await rateLimit(env, `team-join:${user.id}`, 8, 3600))) return fail('Team join rate limit reached.', 429, cors || {});
    const body = await readBody(request), code = String(body.joinCode || '').trim();
    if (code.length < 20 || code.length > 128) return fail('Invalid team join code.', 400, cors || {});
    if (await getTeam(env, user.id)) return fail('You already belong to a team.', 409, cors || {});
    const team = await env.DB.prepare(`SELECT t.id,t.name,t.slug,(SELECT COUNT(*) FROM team_members tm WHERE tm.team_id=t.id) AS member_count FROM teams t WHERE t.join_code_hash=?`).bind(await sha256(code)).first();
    if (!team) return fail('Invalid team join code.', 404, cors || {});
    if (team.member_count >= 6) return fail('This team has reached the six-member limit.', 409, cors || {});
    try { await env.DB.prepare("INSERT INTO team_members(team_id,user_id,role) VALUES(?,?,'member')").bind(team.id, user.id).run(); }
    catch { return fail('Unable to join this team.', 409, cors || {}); }
    await audit(env, user, 'team.join', 'team', team.id); return response({ team: { ...team, role: 'member' } }, 200, cors || {});
  }
  if (path === '/api/teams/transfer' && request.method === 'POST') {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    const team = await getTeam(env,user.id); if (!team || team.role !== 'owner') return fail('Team owner permission required.',403,cors || {});
    const body = await readBody(request), targetHandle = String(body.handle || '').trim();
    const target = await env.DB.prepare(`SELECT u.id,u.handle FROM team_members tm JOIN users u ON u.id=tm.user_id WHERE tm.team_id=? AND u.handle=? COLLATE NOCASE AND tm.role='member'`).bind(team.id,targetHandle).first();
    if (!target) return fail('Target handle must belong to this team.',404,cors || {});
    await env.DB.batch([
      env.DB.prepare("UPDATE team_members SET role='member' WHERE team_id=? AND user_id=?").bind(team.id,user.id),
      env.DB.prepare("UPDATE team_members SET role='owner' WHERE team_id=? AND user_id=?").bind(team.id,target.id),
      env.DB.prepare('UPDATE teams SET owner_id=? WHERE id=?').bind(target.id,team.id)
    ]);
    await audit(env,user,'team.transfer_owner','team',team.id,{newOwner:target.handle}); return response({ok:true,newOwner:target.handle},200,cors || {});
  }
  if (path === '/api/teams/leave' && request.method === 'POST') {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    const team = await getTeam(env, user.id); if (!team) return fail('You are not in a team.', 404, cors || {});
    if (team.role === 'owner' && team.member_count > 1) return fail('Team owner must transfer ownership before leaving.', 409, cors || {});
    if (team.role === 'owner') {
      const registrations = await env.DB.prepare('SELECT COUNT(*) AS count FROM event_teams WHERE team_id=?').bind(team.id).first();
      if ((registrations?.count || 0) > 0) return fail('This team is registered for an event and cannot be dissolved. Ask an administrator for help.', 409, cors || {});
      await env.DB.prepare('DELETE FROM teams WHERE id=?').bind(team.id).run();
    }
    else await env.DB.prepare('DELETE FROM team_members WHERE team_id=? AND user_id=?').bind(team.id, user.id).run();
    await audit(env, user, 'team.leave', 'team', team.id); return response({ ok: true }, 200, cors || {});
  }
  if (path === '/api/teams/rotate-code' && request.method === 'POST') {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    if (!(await rateLimit(env, `team-rotate:${user.id}`, 5, 3600))) return fail('Invite rotation rate limit reached.', 429, cors || {});
    const team = await getTeam(env, user.id); if (!team || team.role !== 'owner') return fail('Team owner permission required.', 403, cors || {});
    const code = `CF-JOIN-${randomToken(9)}`;
    await env.DB.prepare('UPDATE teams SET join_code_hash=? WHERE id=?').bind(await sha256(code), team.id).run();
    await audit(env, user, 'team.rotate_join_code', 'team', team.id); return response({ joinCode: code }, 200, cors || {});
  }

  if (path === '/api/events' && request.method === 'GET') {
    const rows = await env.DB.prepare(`SELECT e.id,e.slug,e.name,e.description,e.status,e.starts_at,e.ends_at,
      (SELECT COUNT(*) FROM event_teams et WHERE et.event_id=e.id) AS teams,
      (SELECT COUNT(*) FROM event_challenges ec WHERE ec.event_id=e.id) AS challenges
      FROM events e WHERE e.status!='draft' ORDER BY CASE e.status WHEN 'live' THEN 0 WHEN 'registration' THEN 1 ELSE 2 END,e.starts_at DESC LIMIT 50`).all();
    return response({ events: rows.results || [] }, 200, cors || {});
  }
  const eventMatch = path.match(/^\/api\/events\/([a-z0-9-]+)$/);
  if (eventMatch && request.method === 'GET') {
    const event = await eventBySlug(env, eventMatch[1]); if (!event || event.status === 'draft') return fail('Event not found.', 404, cors || {});
    const count = await env.DB.prepare('SELECT COUNT(*) AS count FROM event_challenges WHERE event_id=?').bind(event.id).first();
    return response({ event: { id: event.id, slug: event.slug, name: event.name, description: event.description, status: event.status, startsAt: event.starts_at, endsAt: event.ends_at, challengeCount: count?.count || 0 } }, 200, cors || {});
  }
  const registerMatch = path.match(/^\/api\/events\/([a-z0-9-]+)\/register$/);
  if (registerMatch && request.method === 'POST') {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    const event = await eventBySlug(env, registerMatch[1]), team = await getTeam(env, user.id);
    if (!event || !team) return fail('Event or team not found.', 404, cors || {});
    if (team.role !== 'owner') return fail('Only the team owner can register the team.', 403, cors || {});
    if (!['registration','live'].includes(event.status)) return fail('This event is not accepting registrations.', 409, cors || {});
    await env.DB.prepare('INSERT OR IGNORE INTO event_teams(event_id,team_id) VALUES(?,?)').bind(event.id, team.id).run();
    await audit(env, user, 'event.register_team', 'event', event.id, { teamId: team.id }); return response({ ok: true, event: event.slug, team: team.name }, 200, cors || {});
  }
  const challengesMatch = path.match(/^\/api\/events\/([a-z0-9-]+)\/challenges$/);
  if (challengesMatch && request.method === 'GET') {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    const event = await eventBySlug(env, challengesMatch[1]), team = await getTeam(env, user.id);
    if (!event || !team || !(await isRegistered(env, event.id, team.id))) return fail('Register a team for this event first.', 403, cors || {});
    const rows = await env.DB.prepare(`SELECT c.id,c.slug,c.title,c.category,c.difficulty,c.description,c.evidence,c.hint,c.points,c.min_points,c.decay_per_solve,c.dynamic_flag,
      CASE WHEN s.id IS NULL THEN 0 ELSE 1 END AS solved,
      (SELECT COUNT(*) FROM solves sx WHERE sx.event_id=ec.event_id AND sx.challenge_id=c.id) AS solve_count
      FROM event_challenges ec JOIN challenges c ON c.id=ec.challenge_id
      LEFT JOIN solves s ON s.event_id=ec.event_id AND s.team_id=? AND s.challenge_id=c.id
      WHERE ec.event_id=? AND c.active=1 ORDER BY ec.sort_order,c.category,c.points`).bind(team.id, event.id).all();
    return response({ challenges: rows.results || [], event: event.slug, team: team.name }, 200, cors || {});
  }
  const solveMatch = path.match(/^\/api\/events\/([a-z0-9-]+)\/solve$/);
  if (solveMatch && request.method === 'POST') {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    const team = await getTeam(env, user.id), event = await eventBySlug(env, solveMatch[1]);
    if (!event || !team || !(await isRegistered(env, event.id, team.id))) return fail('Register a team for this event first.', 403, cors || {});
    if (event.status !== 'live') return fail('Submissions are accepted only while the event is live.', 409, cors || {});
    if (!(await rateLimit(env, `submit:${team.id}:${ip}`, 30, 60)) || !(await rateLimit(env, `submit-user:${user.id}`, 12, 60))) return fail('Submission rate limit reached.', 429, cors || {});
    const body = await readBody(request, 4096), challengeSlug = String(body.challengeSlug || ''), flag = String(body.flag || '');
    if (!validSlug(challengeSlug) || flag.length < 4 || flag.length > 256 || /[\r\n\0]/.test(flag)) return fail('Invalid submission.', 400, cors || {});
    const challenge = await env.DB.prepare(`SELECT c.* FROM challenges c JOIN event_challenges ec ON ec.challenge_id=c.id WHERE ec.event_id=? AND c.slug=? AND c.active=1`).bind(event.id, challengeSlug).first();
    if (!challenge) return fail('Challenge not found.', 404, cors || {});
    const prior = await env.DB.prepare('SELECT points FROM solves WHERE event_id=? AND team_id=? AND challenge_id=?').bind(event.id, team.id, challenge.id).first();
    if (prior) return response({ correct: true, alreadySolved: true, points: prior.points }, 200, cors || {});
    let expectedHash = challenge.flag_hash;
    if (challenge.dynamic_flag) {
      const row = await env.DB.prepare('SELECT flag_hash FROM challenge_team_flags WHERE event_id=? AND team_id=? AND challenge_id=?').bind(event.id, team.id, challenge.id).first();
      expectedHash = row?.flag_hash;
    }
    if (!expectedHash) return fail('Challenge instance is not provisioned yet. Ask the event organizer.', 409, cors || {});
    const correct = equal(await sha256(flag), expectedHash);
    await env.DB.prepare('INSERT INTO attempts(id,event_id,team_id,user_id,challenge_id,correct,attempted_at) VALUES(?,?,?,?,?,?,?)').bind(randomHex(12), event.id, team.id, user.id, challenge.id, correct ? 1 : 0, now()).run();
    if (!correct) return response({ correct: false, message: 'Incorrect flag.' }, 200, cors || {});
    // One SQL statement calculates decay and inserts the solve atomically, so concurrent
    // teams cannot all receive a stale pre-insert solve count.
    const inserted = await env.DB.prepare(`INSERT OR IGNORE INTO solves(id,event_id,team_id,user_id,challenge_id,points,solved_at)
      SELECT ?,?,?,?,?,MAX(?,? - ? * (SELECT COUNT(*) FROM solves WHERE event_id=? AND challenge_id=?)),?
      WHERE NOT EXISTS (SELECT 1 FROM solves WHERE event_id=? AND team_id=? AND challenge_id=?)`)
      .bind(randomHex(12),event.id,team.id,user.id,challenge.id,challenge.min_points,challenge.points,challenge.decay_per_solve,event.id,challenge.id,now(),event.id,team.id,challenge.id).run();
    if (!inserted.meta?.changes) {
      const existing = await env.DB.prepare('SELECT points FROM solves WHERE event_id=? AND team_id=? AND challenge_id=?').bind(event.id, team.id, challenge.id).first();
      return response({ correct: true, alreadySolved: true, points: existing?.points || 0 }, 200, cors || {});
    }
    const awarded = await env.DB.prepare('SELECT points FROM solves WHERE event_id=? AND team_id=? AND challenge_id=?').bind(event.id,team.id,challenge.id).first();
    const points = awarded?.points || 0;
    await audit(env, user, 'challenge.solve', 'challenge', challenge.id, { eventId: event.id, teamId: team.id, points });
    return response({ correct: true, points, message: `Correct flag. ${points} points awarded.` }, 200, cors || {});
  }

  if (path === '/api/leaderboard' && request.method === 'GET') {
    const slug = url.searchParams.get('event');
    if (slug) {
      const event = await eventBySlug(env, slug); if (!event || event.status === 'draft') return fail('Event not found.', 404, cors || {});
      const rows = await env.DB.prepare(`SELECT t.id,t.name,COALESCE(SUM(s.points),0) AS points,COUNT(s.id) AS solves,MAX(s.solved_at) AS last_solve
        FROM event_teams et JOIN teams t ON t.id=et.team_id LEFT JOIN solves s ON s.event_id=et.event_id AND s.team_id=et.team_id
        WHERE et.event_id=? GROUP BY t.id ORDER BY points DESC,solves DESC,last_solve ASC,t.name COLLATE NOCASE LIMIT 100`).bind(event.id).all();
      return response({ entries: rows.results || [], event: event.slug }, 200, cors || {});
    }
    const rows = await env.DB.prepare(`SELECT t.id,t.name,COALESCE(SUM(s.points),0) AS points,COUNT(s.id) AS solves,COUNT(DISTINCT s.event_id) AS events,MAX(s.solved_at) AS last_solve
      FROM teams t LEFT JOIN solves s ON s.team_id=t.id GROUP BY t.id ORDER BY points DESC,solves DESC,last_solve ASC,t.name COLLATE NOCASE LIMIT 100`).all();
    return response({ entries: rows.results || [] }, 200, cors || {});
  }

  if (path === '/api/certificates/me' && request.method === 'GET') {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    const rows = await env.DB.prepare(`SELECT c.id,c.signature_hash,e.name AS event_name,t.name AS team_name,c.issued_at
      FROM certificates c JOIN events e ON e.id=c.event_id JOIN teams t ON t.id=c.team_id WHERE c.user_id=? ORDER BY c.issued_at DESC`).bind(user.id).all();
    return response({ certificates: (rows.results || []).map((r) => ({ id:r.id,signature:r.signature_hash,eventName:r.event_name,teamName:r.team_name,issuedAt:r.issued_at })) }, 200, cors || {});
  }
  const certMatch = path.match(/^\/api\/certificates\/([a-f0-9]+)$/);
  if (certMatch && request.method === 'GET') {
    const cert = await env.DB.prepare(`SELECT c.id,c.user_id,c.event_id,c.team_id,c.issued_at,u.handle,e.name AS event_name,t.name AS team_name
      FROM certificates c JOIN users u ON u.id=c.user_id JOIN events e ON e.id=c.event_id JOIN teams t ON t.id=c.team_id WHERE c.id=?`).bind(certMatch[1]).first();
    if (!cert || !env.CERTIFICATE_SECRET) return fail('Certificate not found.', 404, cors || {});
    const signature = await hmac(env.CERTIFICATE_SECRET, `${cert.id}:${cert.user_id}:${cert.event_id}:${cert.team_id}`);
    if (!equal(signature, url.searchParams.get('sig') || '')) return fail('Certificate signature is invalid.', 403, cors || {});
    const score = await env.DB.prepare('SELECT COALESCE(SUM(points),0) AS points,COUNT(*) AS solves FROM solves WHERE event_id=? AND team_id=?').bind(cert.event_id,cert.team_id).first();
    return response({ certificate: { id:cert.id,handle:cert.handle,team:cert.team_name,event:cert.event_name,issuedAt:cert.issued_at,points:score.points,solves:score.solves,verified:true } }, 200, cors || {});
  }

  if (path.startsWith('/api/internal/')) {
    if (!(await rateLimit(env, `runner:${ip}`, 30, 60))) return fail('Runner rate limit reached.', 429, cors || {});
    const supplied = (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
    if (!env.CHALLENGE_RUNNER_SECRET || !equal(supplied, env.CHALLENGE_RUNNER_SECRET)) return fail('Forbidden.', 403, cors || {});
    if (path === '/api/internal/flags/issue' && request.method === 'POST') {
      const body = await readBody(request), event = await eventBySlug(env, String(body.eventSlug || ''));
      const challenge = await env.DB.prepare('SELECT * FROM challenges WHERE slug=? AND active=1 AND dynamic_flag=1').bind(String(body.challengeSlug || '')).first();
      const teamId = String(body.teamId || '');
      if (!event || !challenge || !teamId || !(await isRegistered(env,event.id,teamId))) return fail('Event, dynamic challenge, or registered team not found.', 404, cors || {});
      if (!['live','registration'].includes(event.status)) return fail('Event is not active.', 409, cors || {});
      const flag = await issueDynamicFlag(env,event,teamId,challenge);
      return response({ flag, eventSlug:event.slug, challengeSlug:challenge.slug, teamId }, 200, cors || {});
    }
    return fail('Not found.', 404, cors || {});
  }

  if (path.startsWith('/api/admin/')) {
    const user = await authenticate(request, env); if (!user) return fail('Authentication required.', 401, cors || {});
    if (!(await requireAdmin(user, env))) return fail('Administrator permission required.', 403, cors || {});
    if (!(await rateLimit(env, `admin:${user.id}`, 90, 60))) return fail('Administrator API rate limit reached.', 429, cors || {});
    if (path === '/api/admin/events' && request.method === 'GET') {
      const rows = await env.DB.prepare(`SELECT e.id,e.slug,e.name,e.description,e.status,e.starts_at,e.ends_at,
        (SELECT COUNT(*) FROM event_teams et WHERE et.event_id=e.id) AS teams,
        (SELECT COUNT(*) FROM event_challenges ec WHERE ec.event_id=e.id) AS challenges
        FROM events e ORDER BY e.created_at DESC LIMIT 100`).all();
      return response({ events:rows.results || [] },200,cors || {});
    }
    const eventTeamsMatch = path.match(/^\/api\/admin\/events\/([a-f0-9]+)\/teams$/);
    if (eventTeamsMatch && request.method === 'GET') {
      const rows = await env.DB.prepare(`SELECT t.id,t.name,t.slug,et.registered_at,
        (SELECT COUNT(*) FROM team_members tm WHERE tm.team_id=t.id) AS member_count,
        (SELECT COALESCE(SUM(s.points),0) FROM solves s WHERE s.event_id=et.event_id AND s.team_id=t.id) AS points
        FROM event_teams et JOIN teams t ON t.id=et.team_id WHERE et.event_id=? ORDER BY points DESC,t.name`).bind(eventTeamsMatch[1]).all();
      return response({teams:rows.results || []},200,cors || {});
    }
    if (path === '/api/admin/users' && request.method === 'GET') {
      const rows = await env.DB.prepare(`SELECT u.id,u.handle,u.created_at,u.disabled,t.name AS team_name
        FROM users u LEFT JOIN team_members tm ON tm.user_id=u.id LEFT JOIN teams t ON t.id=tm.team_id
        ORDER BY u.created_at DESC LIMIT 200`).all();
      return response({ users: (rows.results || []).map(row => ({ ...row, is_self: row.id === user.id })) },200,cors || {});
    }
    if (path === '/api/admin/challenges' && request.method === 'GET') {
      const rows = await env.DB.prepare(`SELECT c.id,c.slug,c.title,c.category,c.difficulty,c.points,c.min_points,c.decay_per_solve,c.dynamic_flag,c.active,
        (SELECT COUNT(*) FROM event_challenges ec WHERE ec.challenge_id=c.id) AS event_count
        FROM challenges c ORDER BY c.created_at DESC LIMIT 200`).all();
      return response({ challenges:rows.results || [] },200,cors || {});
    }
    if (path === '/api/admin/overview' && request.method === 'GET') {
      const [users,teams,events,challenges,solves,attempts] = await Promise.all([
        env.DB.prepare('SELECT COUNT(*) AS n FROM users WHERE disabled=0').first(), env.DB.prepare('SELECT COUNT(*) AS n FROM teams').first(),
        env.DB.prepare('SELECT COUNT(*) AS n FROM events').first(), env.DB.prepare('SELECT COUNT(*) AS n FROM challenges').first(),
        env.DB.prepare('SELECT COUNT(*) AS n FROM solves').first(), env.DB.prepare('SELECT COUNT(*) AS n FROM attempts').first()
      ]);
      return response({ stats:{users:users.n,teams:teams.n,events:events.n,challenges:challenges.n,solves:solves.n,attempts:attempts.n} }, 200, cors || {});
    }
    if (path === '/api/admin/events' && request.method === 'POST') {
      const body = await readBody(request), name = String(body.name || '').trim(), slug = String(body.slug || '').trim().toLowerCase(), description = String(body.description || '').trim();
      const status = String(body.status || 'draft');
      if (name.length < 4 || name.length > 80 || !validSlug(slug) || description.length > 2000 || !['draft','registration','live','ended'].includes(status)) return fail('Invalid event fields.', 400, cors || {});
      const id = randomHex(16), starts = parseDate(body.startsAt), ends = parseDate(body.endsAt);
      if (body.startsAt && !starts || body.endsAt && !ends || starts && ends && ends <= starts) return fail('Invalid event dates.', 400, cors || {});
      try { await env.DB.prepare('INSERT INTO events(id,slug,name,description,status,starts_at,ends_at,created_by) VALUES(?,?,?,?,?,?,?,?)').bind(id,slug,name,description,status,starts,ends,user.id).run(); }
      catch { return fail('Event slug is already in use.', 409, cors || {}); }
      await audit(env,user,'admin.event.create','event',id,{slug}); return response({ event:{id,slug,name,status} },201,cors || {});
    }
    const statusMatch = path.match(/^\/api\/admin\/events\/([a-f0-9]+)\/status$/);
    if (statusMatch && request.method === 'PATCH') {
      const body = await readBody(request), status = String(body.status || '');
      if (!['draft','registration','live','ended'].includes(status)) return fail('Invalid event status.',400,cors || {});
      const result = await env.DB.prepare('UPDATE events SET status=? WHERE id=?').bind(status,statusMatch[1]).run();
      if (!result.meta?.changes) return fail('Event not found.',404,cors || {});
      await audit(env,user,'admin.event.status','event',statusMatch[1],{status}); return response({ok:true,status},200,cors || {});
    }
    if (path === '/api/admin/challenges' && request.method === 'POST') {
      const body = await readBody(request), slug = String(body.slug || '').trim().toLowerCase(), title = String(body.title || '').trim(), category = String(body.category || '').trim(), difficulty = String(body.difficulty || 'Easy'), dynamic = Boolean(body.dynamicFlag), flag = String(body.flag || '');
      const points = Number(body.points), minPoints = Number(body.minPoints ?? 50), decay = Number(body.decayPerSolve ?? 0);
      if (!validSlug(slug) || title.length < 4 || title.length > 100 || category.length < 2 || category.length > 40 || !['Easy','Medium','Hard','Insane'].includes(difficulty) || !Number.isInteger(points) || points < 1 || points > 10000 || !Number.isInteger(minPoints) || minPoints < 1 || minPoints > points || !Number.isInteger(decay) || decay < 0 || decay > points || (!dynamic && (flag.length < 4 || flag.length > 256)) || String(body.description || '').length > 5000 || String(body.evidence || '').length > 20000 || String(body.hint || '').length > 1000) return fail('Invalid challenge fields.',400,cors || {});
      const id = randomHex(16), digest = dynamic ? null : await sha256(flag);
      try { await env.DB.prepare(`INSERT INTO challenges(id,slug,title,category,difficulty,description,evidence,hint,points,min_points,decay_per_solve,dynamic_flag,flag_hash,active)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1)`).bind(id,slug,title,category,difficulty,String(body.description || ''),String(body.evidence || ''),String(body.hint || ''),points,minPoints,decay,dynamic?1:0,digest).run(); }
      catch { return fail('Challenge slug is already in use.',409,cors || {}); }
      if (body.eventId) {
        try { await env.DB.prepare('INSERT INTO event_challenges(event_id,challenge_id,sort_order) VALUES(?,?,?)').bind(String(body.eventId),id,Number(body.sortOrder || 0)).run(); }
        catch { return fail('Challenge created, but event attachment failed. Attach it from the admin panel.',409,cors || {}); }
      }
      await audit(env,user,'admin.challenge.create','challenge',id,{slug,dynamicFlag:dynamic}); return response({challenge:{id,slug,title,dynamicFlag:dynamic}},201,cors || {});
    }
    const attachMatch = path.match(/^\/api\/admin\/events\/([a-f0-9]+)\/challenges$/);
    if (attachMatch && request.method === 'POST') {
      const body = await readBody(request), challenge = await env.DB.prepare('SELECT id FROM challenges WHERE slug=? AND active=1').bind(String(body.challengeSlug || '')).first();
      if (!challenge) return fail('Challenge not found.',404,cors || {});
      try { await env.DB.prepare('INSERT INTO event_challenges(event_id,challenge_id,sort_order) VALUES(?,?,?)').bind(attachMatch[1],challenge.id,Number(body.sortOrder || 0)).run(); }
      catch { return fail('Could not attach challenge. Check event and duplicate attachment.',409,cors || {}); }
      await audit(env,user,'admin.event.attach_challenge','event',attachMatch[1],{challengeId:challenge.id}); return response({ok:true},201,cors || {});
    }
    const toggleMatch = path.match(/^\/api\/admin\/challenges\/([a-f0-9]+)\/active$/);
    if (toggleMatch && request.method === 'PATCH') {
      const body = await readBody(request), active = body.active ? 1 : 0;
      const result = await env.DB.prepare('UPDATE challenges SET active=? WHERE id=?').bind(active,toggleMatch[1]).run();
      if (!result.meta?.changes) return fail('Challenge not found.',404,cors || {});
      await audit(env,user,'admin.challenge.active','challenge',toggleMatch[1],{active:Boolean(active)}); return response({ok:true,active:Boolean(active)},200,cors || {});
    }
    if (path === '/api/admin/submissions' && request.method === 'GET') {
      const rows = await env.DB.prepare(`SELECT a.id,a.correct,a.attempted_at,u.handle,t.name AS team_name,c.title AS challenge_title,e.slug AS event_slug
        FROM attempts a JOIN users u ON u.id=a.user_id JOIN teams t ON t.id=a.team_id JOIN challenges c ON c.id=a.challenge_id JOIN events e ON e.id=a.event_id
        ORDER BY a.attempted_at DESC LIMIT 100`).all();
      return response({ submissions:rows.results || [] },200,cors || {});
    }
    if (path === '/api/admin/audit' && request.method === 'GET') {
      const rows = await env.DB.prepare(`SELECT a.id,a.action,a.entity_type,a.entity_id,a.details_json,a.created_at,u.handle
        FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.created_at DESC LIMIT 100`).all();
      return response({ logs:rows.results || [] },200,cors || {});
    }
    const disableMatch = path.match(/^\/api\/admin\/users\/([a-f0-9]+)\/disabled$/);
    if (disableMatch && request.method === 'PATCH') {
      const body = await readBody(request), disabled = body.disabled ? 1 : 0;
      if (disableMatch[1] === user.id) return fail('You cannot disable your own administrator account.',409,cors || {});
      const result = await env.DB.prepare('UPDATE users SET disabled=? WHERE id=?').bind(disabled,disableMatch[1]).run();
      if (!result.meta?.changes) return fail('User not found.',404,cors || {});
      if (disabled) await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(disableMatch[1]).run();
      await audit(env,user,'admin.user.disabled','user',disableMatch[1],{disabled:Boolean(disabled)}); return response({ok:true,disabled:Boolean(disabled)},200,cors || {});
    }
    const issueCertMatch = path.match(/^\/api\/admin\/events\/([a-f0-9]+)\/issue-certificates$/);
    if (issueCertMatch && request.method === 'POST') {
      if (!env.CERTIFICATE_SECRET) return fail('CERTIFICATE_SECRET is not configured.',503,cors || {});
      const event = await env.DB.prepare('SELECT id,name FROM events WHERE id=?').bind(issueCertMatch[1]).first(); if (!event) return fail('Event not found.',404,cors || {});
      const eligible = await env.DB.prepare(`SELECT DISTINCT tm.user_id,tm.team_id FROM team_members tm JOIN solves s ON s.team_id=tm.team_id
        WHERE s.event_id=?`).bind(event.id).all();
      let issued = 0;
      for (const row of (eligible.results || [])) {
        const id = randomHex(16), signature = await hmac(env.CERTIFICATE_SECRET,`${id}:${row.user_id}:${event.id}:${row.team_id}`);
        const result = await env.DB.prepare('INSERT OR IGNORE INTO certificates(id,user_id,event_id,team_id,signature_hash,issued_at) VALUES(?,?,?,?,?,?)').bind(id,row.user_id,event.id,row.team_id,signature,now()).run();
        issued += result.meta?.changes || 0;
      }
      await audit(env,user,'admin.certificates.issue','event',event.id,{issued}); return response({ok:true,issued},200,cors || {});
    }
    return fail('Admin endpoint not found.',404,cors || {});
  }
  return fail('Not found.',404,cors || {});
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      console.error('CipherForge API error:', error?.message || 'unknown');
      const cors = corsHeaders(request, env);
      const inputError = ['Content-Type must be application/json.','Invalid JSON body.','Request body is too large.'].includes(error?.message);
      return fail(inputError ? error.message : 'Internal server error.', inputError ? 400 : 500, cors || {});
    }
  }
};
