# CipherForge API reference (v1.1)

Base URL: `https://api.example.com` (replace with your API custom domain).

Browser account authentication uses a server-issued `__Host-cf_session` cookie with `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/` and no `Domain` attribute. The frontend uses `fetch(..., { credentials: 'include' })`; JavaScript never receives the session token. State-changing browser requests require an exact allowed `Origin`. `Content-Type: application/json` is required for POST/PATCH bodies. All API responses are `Cache-Control: no-store`.

For browser cookies to work reliably, the frontend and API must use HTTPS sibling subdomains under the same registrable domain, such as `arena.example.com` and `api.example.com`. `pages.dev` plus `workers.dev` is not a supported production auth topology for this cookie mode.

## Public

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Health/version check |
| GET | `/api/events` | Published events |
| GET | `/api/events/:slug` | Event metadata |
| GET | `/api/leaderboard` | Overall team leaderboard |
| GET | `/api/leaderboard?event=:slug` | Event leaderboard |
| GET | `/api/certificates/:id?sig=:signature` | Public signed certificate check |

## Account

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/register` | Register and set HttpOnly session cookie; returns one-time recovery code |
| POST | `/api/login` | Verify credentials and set HttpOnly session cookie |
| POST | `/api/recover` | Reset password using one-time recovery code; revokes all sessions and returns replacement code |
| POST | `/api/logout` | Revoke current cookie session and clear cookie |
| GET | `/api/me` | Current profile, team, stats, certificates and admin boolean |

Registration body: `{"handle":"team_member","password":"a-long-unique-password"}`. Handles are 3–20 characters matching `[A-Za-z0-9_-]`; passwords are 15–128 Unicode characters with a 512-byte UTF-8 ceiling.

Recovery body: `{"handle":"team_member","recoveryCode":"CF-REC-...","newPassword":"another-long-password"}`.

## Teams

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/teams` | Current team and members |
| POST | `/api/teams` | Create team; returns invite code once |
| POST | `/api/teams/join` | Join with invite code |
| POST | `/api/teams/rotate-code` | Owner rotates invite code |
| POST | `/api/teams/transfer` | Owner transfers ownership to a current member |
| POST | `/api/teams/leave` | Leave team; owner must transfer if other members remain |

A user belongs to at most one team. Team size is limited to six at both API and database layers. Invite codes are stored as hashes.

## Events and competition

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/events/:slug/register` | Team owner registers the team |
| GET | `/api/events/:slug/challenges` | Registered team's challenge list, safe metadata only |
| POST | `/api/events/:slug/solve` | Server-side flag submission and scoring |

Solve body: `{"challengeSlug":"comment-trail","flag":"CTF{...}"}`. Points are computed by the Worker. The client cannot choose points, team, user or flag hash.

## Admin routes

All require a valid cookie session and an exact user ID in Worker secret `ADMIN_USER_IDS`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/admin/overview` | Counters |
| GET | `/api/admin/events` | All events, including drafts |
| GET | `/api/admin/users` | Participant handles, team, creation time and status (no credentials) |
| POST | `/api/admin/events` | Create event |
| PATCH | `/api/admin/events/:id/status` | Change `draft`, `registration`, `live`, `ended` |
| GET | `/api/admin/events/:id/teams` | Registered team IDs for runner orchestration |
| POST | `/api/admin/events/:id/challenges` | Attach existing challenge by slug |
| GET | `/api/admin/challenges` | Challenge catalogue metadata |
| POST | `/api/admin/challenges` | Create static or dynamic-flag challenge |
| PATCH | `/api/admin/challenges/:id/active` | Enable/disable challenge |
| GET | `/api/admin/submissions` | Recent accepted/rejected attempts |
| GET | `/api/admin/audit` | Recent administrative/competition audit records |
| POST | `/api/admin/events/:id/issue-certificates` | Issue signed certificates to eligible team members |
| PATCH | `/api/admin/users/:id/disabled` | Disable/enable participant; revokes sessions when disabled |

## Internal runner route

`POST /api/internal/flags/issue` requires `Authorization: Bearer <CHALLENGE_RUNNER_SECRET>`. It accepts `{ "eventSlug":"...", "challengeSlug":"...", "teamId":"..." }` and returns a deterministic team/event/challenge-specific `CF{...}` flag. This is a trusted server-to-server management endpoint. Never expose its secret to a browser, participant container, challenge artifact or repository.

## Example curl flow

Supply the configured browser `Origin`; the session cookie is written to a private cookie jar, not returned in JSON:

```bash
API='https://api.example.com'
ORIGIN='https://arena.example.com'
curl -i -c cf-cookies.txt -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -d '{"handle":"operator","password":"use-a-unique-passphrase-of-15-or-more"}' "$API/api/register"
curl -i -b cf-cookies.txt -H "Origin: $ORIGIN" "$API/api/me"
curl -i -b cf-cookies.txt -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -d '{}' "$API/api/logout"
```

Protect `cf-cookies.txt` like a password; never commit it.

## Common status codes

- `200` success
- `201` resource created
- `400` invalid input
- `401` missing/invalid/expired session
- `403` missing role, event registration or allowed origin
- `404` unknown resource
- `409` duplicate/conflicting state or challenge not provisioned
- `429` rate limit
- `500` internal error
