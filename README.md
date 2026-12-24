# CipherForge Global Arena v1.1

CipherForge is a hybrid CTF competition platform with a static frontend, Cloudflare Worker API and D1 database. This v1.1 package hardens account sessions, password storage, origin/CSRF controls, database membership limits and the browser WASM learning lab.

## Architecture

```text
Browser: https://arena.example.com
   ├─ Static HTML/CSS/JS (Cloudflare Pages)
   └─ credentialed same-site HTTPS requests
             ↓
API: https://api.example.com (Cloudflare Worker)
   ├─ HttpOnly __Host-cf_session cookie
   ├─ password verification, authorization, rate limits
   ├─ server-side flag validation and score calculation
   └─ Cloudflare D1 (users, teams, events, flags, solves, audit)

Trusted challenge management plane
   └─ separate CHALLENGE_RUNNER_SECRET; never sent to browsers/players
```

Use sibling custom subdomains in the same registrable domain. The frontend and API are different origins but same-site. The v1.1 cookie uses `SameSite=Strict`; separate `pages.dev` and `workers.dev` hostnames are not supported for production authentication.

## Security highlights

- PBKDF2-HMAC-SHA-256 with 600,000 iterations for newly created and upgraded account passwords; legacy accounts upgrade after successful login.
- 256-bit random server-side sessions; SHA-256 verifiers in D1; HttpOnly/Secure/SameSite cookie only, no token in Web Storage.
- Exact Origin allow-list, credentialed CORS and rate limits for identity, recovery, team, solve, runner and admin actions.
- Admin access through exact immutable IDs in `ADMIN_USER_IDS`.
- Database-enforced team member cap and unique solves.
- Bounded request bodies, strict security headers and a disposable Worker WASM lab with a 2.5-second timeout and 16 MiB memory ceiling.

Security is not zero-risk. Read [`SECURITY.md`](SECURITY.md) and [`docs/RELEASE-CHECKLIST.md`](docs/RELEASE-CHECKLIST.md) before production. Browser WASM is not a hostile-code VM; use isolated microVMs/containers for hostile challenge execution.

## Files

- `site/` — homepage, account/dashboard, admin, local encrypted vault, WASM lab and security/legal pages.
- `worker/` — Cloudflare Worker API, D1 migrations and deployment settings.
- `runner/` — isolated-runner design notes and Docker hardening example (not a deployed runner service).
- `tests/` — API integration tests, static security contracts and project validator.
- `docs/` — API reference, deployment steps and release checklist.

## Deployment

Follow [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) in order. Important: back up D1 before applying migration 0004; it intentionally revokes every pre-v1.1 session. Existing users can sign in again; passwords and competition records are preserved.

Set `ADMIN_USER_IDS`, `CHALLENGE_RUNNER_SECRET` and `CERTIFICATE_SECRET` as Worker secrets. The first administrator must register, obtain their D1 user ID, then add that exact ID to `ADMIN_USER_IDS`.

## Validate locally

```bash
cd worker
npm test
cd ..
python3 tests/validate_project.py
```

Node.js 20+ is recommended. Wrangler is installed by `npm install` under `worker/`.

## Capacity note

Cloudflare Workers Free currently has a 10 ms CPU-time budget per request. The 600,000-iteration PBKDF2 setting must be benchmarked on the actual plan; a higher CPU tier or external identity provider may be needed. Do not weaken password hashing to fit a quota without a documented security decision.
