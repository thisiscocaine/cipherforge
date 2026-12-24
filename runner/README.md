# Isolated challenge runner — deployment boundary

CipherForge v1.0 includes a **runner integration contract**, not a hosted container fleet. Cloudflare Workers/D1 do not execute learner-supplied native binaries or Docker containers. A real pwn, service-exploitation or malware-analysis lab needs a separately administered Linux host/VM fleet.

## Dynamic team flags

The orchestrator must keep `CHALLENGE_RUNNER_SECRET` server-side and request a per-team flag from the Worker:

```http
POST /api/internal/flags/issue
Authorization: Bearer <CHALLENGE_RUNNER_SECRET>
Content-Type: application/json

{"eventSlug":"spring-ctf","challengeSlug":"heap-warmup","teamId":"<D1 team id>"}
```

The response includes a stable `CF{...}` flag for that event/team/challenge tuple. Inject it into that team's isolated instance as an environment variable or protected file. The participant container must never receive the runner secret. A team can submit the injected flag to `/api/events/<eventSlug>/solve`.

Admins can obtain registered team IDs through `GET /api/admin/events/<eventId>/teams`.

## Hardening example

`docker-compose.example.yml` demonstrates a no-network, read-only, non-root, resource-limited throwaway container. Adapt it per challenge. Do not mount `/var/run/docker.sock`, host filesystems, cloud credentials, or the runner secret. Use per-instance networks only when necessary and isolate the management plane from participant networks.

For production multi-tenant labs, use disposable VMs or a purpose-built orchestration layer, strong tenant boundaries, egress filtering, quotas, lifecycle cleanup, image signing/scanning, host patching, and independent security review. Do not assume Docker alone is a complete security boundary.
