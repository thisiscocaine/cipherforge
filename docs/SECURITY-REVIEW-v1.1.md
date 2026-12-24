# CipherForge v1.1 — Security Review

**Review type:** Source-code hardening review and local automated regression testing  
**Version:** 1.1.0  
**Status:** Hardened MVP; not production-certified

## Scope reviewed

- Worker authentication, session lifecycle, recovery, admin authorization and API request validation.
- CORS, state-changing request origin checks, response headers and rate limiting.
- D1 migrations, uniqueness constraints, team ownership and team-member limits.
- Browser session handling, local encrypted vault, CSP and WASM worker execution.
- Automated integration/contract tests and SQLite migration/constraint checks.

This review did not include a live-host penetration test, independent third-party audit, Cloudflare account review, browser fuzzing, source-to-binary supply-chain verification or a production load test.

## Findings addressed in v1.1

| Area | Previous risk | v1.1 change | Verification |
|---|---|---|---|
| Session theft | JavaScript-readable browser token storage | `__Host-` Secure, HttpOnly, SameSite=Strict cookie; server stores only SHA-256 verifier | Integration test confirms cookie auth and bearer-token rejection |
| CSRF / cross-origin mutation | Broad or implicit origin trust | Exact Origin allow-list, credentialed CORS and rejection of cross-site Fetch Metadata for mutations | Integration tests reject disallowed and missing mutation Origin |
| Password guessing / weak hashes | 120,000 PBKDF2 iterations and no generic dummy KDF path | 600,000 PBKDF2-HMAC-SHA-256 iterations for new passwords; legacy accounts upgrade after successful login; dummy KDF and IP/account limits | Auth tests verify iteration setting and login flow |
| Admin privilege escalation | Admin selection by mutable handle | Immutable account IDs in `ADMIN_USER_IDS` Worker secret | Static and integration checks; deployment guide documents bootstrap |
| Recovery replay | Read-then-write recovery-code consumption | Conditional atomic update consumes the recovery verifier exactly once; all sessions revoked | Recovery integration test |
| Rate-limit races | Separate read/update counter path | Atomic D1 UPSERT with `RETURNING count`; user/IP buckets on sensitive routes | Integration tests and code review |
| Request body abuse | Full body parse before size check | Streamed JSON body with declared and actual byte limits; strict content type and UTF-8 parsing | Contract/source checks |
| Team integrity | API-only team size validation and owner consistency assumptions | D1 triggers cap teams at six members; unique partial owner index | SQLite migration validator attempts overflow and duplicate owner |
| WASM resource abuse | Compilation on page thread and weak memory checks | Disposable Worker, 2.5-second termination, 1 MiB module cap, no imports/tables/start functions, explicit single-memory ceiling (16 MiB) | Runtime tests execute sample and reject memory maximum above 16 MiB |
| Browser content policy | Less restrictive browser defaults | CSP, HSTS, frame denial, nosniff, no-referrer, Permissions Policy, COOP/CORP | Project validation and source review |
| Local notes vault | Lower KDF work factor for new vaults | New vaults use 600,000 PBKDF2 iterations; older encrypted backups remain importable | Contract test checks new KDF and legacy iteration bounds |

## Test results in this source package

- Node test suite: **18 passed, 0 failed**.
- Python SQLite migration / project validator: **PASS**.
- `node --check` for Worker and all front-end JavaScript: **PASS**.
- Bundled WASM sample executed in the worker harness; `add(19, 23)` returned `42`.
- WASM module with a declared maximum of 512 pages was rejected by the 16 MiB policy.
- Existing v0.2 challenge data is retained by the migration validation; v1.0 sessions are revoked by migration 0004.

Tests are regression evidence, not proof that vulnerabilities are absent.

## Deployment requirements before public launch

1. Deploy frontend and API on HTTPS sibling custom domains in one registrable domain, such as `arena.example.com` and `api.example.com`. The cookie is host-only and SameSite=Strict; separate `pages.dev` / `workers.dev` sites are not the supported production topology.
2. Set the exact `ALLOWED_ORIGINS`, `site/config.js` API hostname and `site/_headers` CSP API hostname. Do not use wildcard origins.
3. Set independent high-entropy `CHALLENGE_RUNNER_SECRET` and `CERTIFICATE_SECRET` values, and configure `ADMIN_USER_IDS` with immutable account IDs. Protect Cloudflare with MFA and least privilege.
4. Back up D1 before applying migration 0004. It intentionally invalidates all existing sessions; users must log in again. It preserves users and competition data.
5. Benchmark password registration/login at expected concurrency on the chosen Worker plan. Cloudflare Free has a documented per-request CPU-time constraint; the 600,000-iteration KDF must be proven to fit or the deployment must use a plan/identity provider that supports it.
6. Enable Cloudflare abuse protections, traffic monitoring, usage alerts, backup retention, and a documented restore/incident procedure.
7. Protect the admin route with an additional organizational access control (for example, an authenticated access gateway) and require MFA for administrator identities. Application-level password login is not a substitute for administrator MFA.
8. Replace the placeholder privacy/security contact, publish data retention and deletion processes, and review legal notices for the operator's jurisdiction.
9. Run a staging penetration test and load test before inviting real competitors. Fix all high/critical findings and retest.

## Residual risks and limitations

- No software can promise zero risk or eliminate zero-days in browsers, JavaScript engines, WebAssembly runtimes, Cloudflare, TLS, DNS or operating systems.
- The WASM lab is a bounded educational runner, **not** a hostile-code VM. It cannot guarantee a hard process memory quota or protect a compromised browser. Do not use it for arbitrary native code, kernel exploitation, malware detonation or untrusted network services.
- A real pwn/malware/network challenge service requires dedicated disposable microVM/container infrastructure, network egress controls, per-instance credentials, CPU/memory/PID quotas and a separate control plane. That service is not included in this package.
- Administrator MFA, email verification, an abuse-reporting workflow, self-service account deletion, a production container scheduler, a WAF policy tailored to the event and independent SOC monitoring are not implemented here.
- D1 rate limiting and application checks cannot stop all distributed denial-of-service, provider-level outages or account/cost exhaustion.
- Compromise of Cloudflare account credentials, Worker secrets, D1 operator credentials, or an authorized administrator remains critical.
- The supplied deployment config uses example custom domains and a placeholder D1 database ID. The website is not deployed by this source archive.

## Go-live decision

**Do not describe this release as zero-risk or certified secure.** Treat it as a hardened MVP that is ready for staging validation. Public competition launch should wait for custom-domain deployment, Worker/KDF benchmarking, administrator MFA/access-gateway controls, backups/monitoring, and an independent penetration test.
