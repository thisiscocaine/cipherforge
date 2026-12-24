# Production release checklist — CipherForge v1.1

## Identity and infrastructure
- [ ] Use a dedicated Cloudflare account with MFA and least-privilege members.
- [ ] Use HTTPS sibling custom domains for frontend/API (`arena.example.com` + `api.example.com`).
- [ ] Configure exact `ALLOWED_ORIGINS`, `site/config.js` API URL and CSP `connect-src`; no wildcard or localhost in production.
- [ ] Disable `workers.dev` and use a Worker custom domain/route.
- [ ] Back up D1 and test restore before migration 0004; confirm all previous users must log in again.
- [ ] Set independent `ADMIN_USER_IDS`, `CHALLENGE_RUNNER_SECRET`, `CERTIFICATE_SECRET` Worker secrets.
- [ ] Protect the Git repository, production branch and deployment credentials.
- [ ] Configure usage/spending alerts, logs, retention and incident response.

## Application security
- [ ] Benchmark registration/login KDF at 600,000 PBKDF2 iterations on the actual Worker plan. Workers Free has 10 ms CPU/request; confirm the KDF fits or use a plan/identity provider that does.
- [ ] Verify `__Host-cf_session` cookie attributes, exact CORS origin and credentialed browser fetches.
- [ ] Test rejection of missing, disallowed and cross-site Origins on every state-changing route.
- [ ] Test logout, expiry, recovery and account disable all revoke sessions.
- [ ] Verify admin access uses only the exact user ID allow-list; non-admin users receive 403.
- [ ] Test rate limits across login, recovery, registration, team invite/rotation, solve, runner and admin routes.
- [ ] Test concurrent team joins cannot exceed six members; test duplicate concurrent solves award one score.
- [ ] Confirm public routes never emit password/recovery/session/flag hashes or runner secrets.
- [ ] Test malformed/oversized JSON, XSS payloads and invalid slugs/IDs.
- [ ] Test WASM timeout, imports, start functions, tables, oversized files and memory limits in supported browsers.
- [ ] Perform independent penetration testing and an external code review.

## Competition operations
- [ ] Publish rules, event time zone, code of conduct and responsible-use policy.
- [ ] Validate each challenge, hints, flags and scoring configuration.
- [ ] Isolate challenge instances outside the Worker; keep runner management network separate.
- [ ] Deny challenge egress by default and use per-instance quotas/credentials.
- [ ] Prepare abuse reporting, incident escalation and event shutdown procedure.
