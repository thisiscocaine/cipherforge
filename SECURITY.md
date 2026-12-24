# CipherForge v1.1 — Security model, controls and limits

## Security target

This release hardens the application against common account, browser, API and competition-integrity failures. It is **not risk-free**, has not undergone an independent penetration test, and must not be advertised as a certified secure platform.

## Implemented controls

### Identity and sessions
- New passwords use PBKDF2-HMAC-SHA-256 with 600,000 iterations and a unique 128-bit random salt. This follows OWASP's PBKDF2 recommendation for environments where PBKDF2 is required/available; OWASP prefers Argon2id for most new systems. Benchmark on the actual Worker plan.
- Existing 120,000-iteration accounts are upgraded to 600,000 after successful login. Password reset writes the new work factor too.
- Login performs a dummy KDF for unknown/disabled handles and uses a generic authentication error. Login and recovery are rate-limited by IP and account-derived bucket.
- Browser sessions are random 256-bit secrets. Only SHA-256 token hashes are stored in D1. The raw value is sent only as a `__Host-` `Secure; HttpOnly; SameSite=Strict` cookie; it is not returned to JavaScript or stored in Web Storage.
- State-changing browser requests require an exact allow-listed `Origin`; cross-site Fetch Metadata is rejected. CORS uses an exact allow-list and credentialed requests.
- Logout and recovery revoke sessions. Disabling an account revokes its sessions. Existing pre-v1.1 sessions are cleared by migration 0004; everyone must sign in again.
- Passwords must be 15–128 Unicode characters and at most 512 UTF-8 bytes. Recovery codes are high-entropy one-time credentials, stored only as SHA-256 hashes.

### Authorization and data integrity
- Administrator privileges are granted by exact immutable user IDs from the `ADMIN_USER_IDS` Worker secret, not user-chosen handle names.
- The internal runner endpoint has a separate `CHALLENGE_RUNNER_SECRET` and rate limit. Never expose it to browser code or participant containers.
- SQL queries are parameterized. Request JSON is streamed with a hard byte limit before parsing.
- The database enforces one owner per team, a six-member team limit, unique membership, unique team/event/challenge solves and foreign-key relationships.
- Flag hashes, password hashes, recovery hashes, session hashes and signing secrets are not returned by public routes.
- Event scoring is calculated and inserted on the server. Duplicate solves cannot score twice.
- Administrative actions are audited. Certificates use HMAC-SHA-256 and a server-side signing secret.

### Browser and WASM lab
- Site headers include restrictive CSP, frame denial, nosniff, no-referrer, Permissions Policy, COOP/CORP, HSTS and an API-specific no-store rule.
- User-provided WASM is compiled and executed only inside disposable Web Workers. Workers are terminated after 2.5 seconds. The lab rejects imports, start functions and tables; it limits module size to 1 MiB and linear memory to one explicitly bounded 16 MiB memory (with an initial-memory cap).
- Dynamic strings are escaped before HTML rendering in the frontend. This remains dependent on future code changes preserving safe output handling.

## Required production configuration

1. Use HTTPS and put the frontend and API on sibling custom subdomains in the same registrable domain, for example `arena.example.com` and `api.example.com`. The API cookie is `SameSite=Strict`; separate `pages.dev` and `workers.dev` sites are not a supported production auth topology because browsers may block third-party cookies.
2. Replace `api.example.com` in `site/config.js` and `site/_headers`, and set `ALLOWED_ORIGINS` to the exact frontend origin. Never use `*`.
3. Set independent random `ADMIN_USER_IDS`, `CHALLENGE_RUNNER_SECRET` and `CERTIFICATE_SECRET` Worker secrets. Never commit secrets.
4. Use Cloudflare custom domains/routes and disable `workers.dev` in production. Protect the Cloudflare account with MFA and least privilege.
5. Back up D1 before migration 0004. It intentionally deletes old sessions but preserves users, challenge history, teams, events and scoring data.
6. Benchmark 600,000-iteration password operations under expected concurrent traffic. Cloudflare Workers Free currently has a 10 ms CPU-time limit per invocation; this KDF may exceed it. Do not silently reduce the KDF. Use a plan with sufficient CPU or an established identity provider if it cannot be supported on the target plan.
7. Configure monitoring, spending/usage alerts, backup retention and restore drills, incident response, and abuse reporting. Review audit-log/attempt retention as the dataset grows.
8. Run independent security review and a staging penetration test before public competition traffic.

## Explicitly out of scope / residual risk

- Zero-day browser, JavaScript engine, WebAssembly runtime, Cloudflare, DNS, TLS or operating-system vulnerabilities.
- Compromise of the Cloudflare account, D1 owner credentials, Worker secrets, or a malicious/compromised administrator.
- Availability attacks beyond configured quotas, provider outages, cost exhaustion, or large-scale distributed abuse.
- Hostile native binaries, kernel exploits, pwn challenges or arbitrary participant code execution. The browser WASM lab is a bounded learning tool, **not** a hostile-code VM. Use disposable microVMs/containers with network egress denial, per-instance credentials, CPU/memory/PID quotas, read-only roots and a separate management plane.
- No production container scheduler, pwn-service fleet, VM fleet, independent SOC, or penetration-test certification is included.

## Reporting

Do not test systems without written authorization. Report vulnerabilities privately to the project owner and include impact, reproducible steps, affected version and a safe proof of concept. Avoid collecting participant data or accessing other teams' private information.
