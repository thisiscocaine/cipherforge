# Deployment guide — CipherForge v1.1

## 0. Required production topology

Use two HTTPS sibling subdomains in the **same Cloudflare zone**, for example:

- Frontend: `https://arena.example.com` (Cloudflare Pages custom domain)
- API: `https://api.example.com` (Cloudflare Worker Custom Domain)

The API sets a host-only `__Host-cf_session` cookie with `SameSite=Strict`. This works with sibling subdomains because they are same-site even though they are different origins. Do not use `pages.dev` for the frontend and `workers.dev` for the API in production: those are different sites and browser third-party-cookie restrictions may block authentication. Cloudflare recommends custom domains for production Workers rather than relying on `workers.dev`.

## 1. Create the D1 database

```bash
cd worker
npm install
npx wrangler login
npx wrangler d1 create cipherforge-db
```

Copy the returned `database_id` into `worker/wrangler.toml`:

```toml
[[d1_databases]]
binding = "DB"
database_name = "cipherforge-db"
database_id = "YOUR_REAL_DATABASE_ID"
migrations_dir = "migrations"
```

The database ID is an identifier, not a credential. Never commit Cloudflare API tokens or Worker secrets.

## 2. Configure frontend, API and exact origins

Set the Worker variable in `worker/wrangler.toml`:

```toml
[vars]
APP_NAME = "CipherForge"
SESSION_TTL_HOURS = "12"
ALLOWED_ORIGINS = "https://arena.example.com"
```

Set `site/config.js`:

```js
window.CIPHERFORGE = {
  API_BASE: 'https://api.example.com',
  BRAND: 'CipherForge',
  VERSION: '1.1.0'
};
```

Set the API host in `site/_headers` under `connect-src`:

```text
connect-src 'self' https://api.example.com
```

Do not include wildcard, localhost, or staging origins in production. Do not allow multiple origins unless each is controlled by you.

## 3. Back up and apply migrations

Before any remote migration, export or back up the D1 database and verify that you can restore it. Apply the forward migrations:

```bash
cd worker
npx wrangler d1 migrations list cipherforge-db --remote
npx wrangler d1 migrations apply cipherforge-db --remote
```

Migration `0004_security_hardening.sql`:
- enforces the six-member team cap at the database layer;
- enforces no more than one team owner;
- adds lookup indexes;
- revokes all existing sessions because v1.1 changes browser authentication from JavaScript-managed bearer tokens to HttpOnly cookies.

Users, teams, events, current challenges, scoring records and the archived v0.2 challenge/solve/attempt tables are preserved. All existing users must sign in again. Do not skip migration 0004.

## 4. Deploy the Worker and attach its custom domain

```bash
cd worker
npx wrangler deploy
```

In Cloudflare Dashboard → Workers & Pages → select `cipherforge-api` → Settings / Domains & Routes → Add Custom Domain → `api.example.com`. The domain must be in your active Cloudflare zone. Keep `workers_dev = false` in production. Verify `https://api.example.com/api/health` returns `1.1.0`.

## 5. Set secrets

Generate different high-entropy secrets:

```bash
openssl rand -base64 48
openssl rand -base64 48
```

Then set the runner and certificate signing secrets:

```bash
npx wrangler secret put CHALLENGE_RUNNER_SECRET
npx wrangler secret put CERTIFICATE_SECRET
```

Create your first account through the deployed frontend and save its one-time recovery code offline. Retrieve its immutable user ID:

```bash
npx wrangler d1 execute cipherforge-db --remote --command "SELECT id, handle FROM users WHERE handle='your_handle' COLLATE NOCASE;"
```

Set that exact ID as the administrator allow-list:

```bash
npx wrangler secret put ADMIN_USER_IDS
```

Enter the returned ID. For multiple administrators, provide a comma-separated list of exact user IDs. Do not use handles. Log out and back in, then open `/admin.html`.

## 6. Deploy the frontend to Pages

1. Push the project to your private or access-controlled Git repository.
2. Cloudflare Dashboard → Workers & Pages → Create → Pages → Import Git repository.
3. Framework preset: None.
4. Build command: `exit 0`.
5. Build output directory: `site`.
6. Deploy and attach the custom domain `arena.example.com` under Pages → Custom domains.
7. Re-check `site/config.js`, `site/_headers` and Worker `ALLOWED_ORIGINS` against the exact hostnames.

The Pages custom-domain flow requires the domain to be in the Cloudflare zone. Confirm both hostnames serve valid HTTPS before testing login.

## 7. Local development

For local development only, temporarily set the API base to `http://127.0.0.1:8787` in `site/config.js` and add `http://127.0.0.1:8788` to the local `ALLOWED_ORIGINS` value in `worker/wrangler.toml`. Start the Worker:

```bash
cd worker
npm install
npx wrangler d1 migrations apply cipherforge-db --local
npx wrangler dev
```

In a second terminal from the repository root:

```bash
python3 -m http.server 8788 --directory site
```

Open `http://127.0.0.1:8788`. After local work, restore the production-only API hostname and origin before committing or deploying. Use untracked `worker/.dev.vars` for local secrets:

```text
ADMIN_USER_IDS=the-local-user-id
CHALLENGE_RUNNER_SECRET=replace-with-a-long-random-local-secret
CERTIFICATE_SECRET=replace-with-a-different-long-random-local-secret
```

## 8. Bootstrap the first event

1. Register the first organizer account and save its one-time recovery code offline.
2. Add its immutable ID to `ADMIN_USER_IDS`, log out and sign in again.
3. Create an event in draft or registration state.
4. Create/attach challenges from `/admin.html`.
5. Create a team, invite teammates privately, and register the team.
6. Set the event to `live` only after staging checks are complete.
7. At the end, set the event to `ended`, then issue certificates.

## 9. Production verification

```bash
curl -i https://api.example.com/api/health
```

In browser Developer Tools → Network, verify:
- registration/login return a `Set-Cookie` with `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/` and no `Domain` attribute;
- response JSON does not contain a session token;
- the browser's API calls send credentials and succeed only from the exact configured origin;
- missing/disallowed origins on mutations are rejected;
- `/api/me` works after login and stops working after logout/recovery/disable;
- non-admin users receive 403 from admin routes;
- public challenge metadata does not expose flag hashes;
- correct/repeated flags award at most one solve;
- oversized request bodies are rejected;
- the WASM lab terminates long-running modules and rejects modules outside configured limits.

## 10. Capacity and password KDF caveat

OWASP's current Password Storage guidance prefers Argon2id for most new systems and lists PBKDF2-HMAC-SHA-256 at 600,000 iterations for PBKDF2 use cases. Cloudflare Workers Free currently documents a 10 ms CPU-time limit per request, while a 600,000-iteration KDF may exceed that budget depending on runtime and hardware. Benchmark the actual Worker deployment before opening registration. Do not reduce the password work factor simply to make the free tier work; use a plan with sufficient CPU or a maintained identity provider if needed. See current Cloudflare and OWASP documentation.

Free-tier request/database quotas can interrupt service. Configure usage alerts, backup/restore drills, incident response and event shutdown procedures. A public high-stakes CTF should not launch on an untested free-tier capacity assumption.
