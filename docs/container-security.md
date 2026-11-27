# Containers (Phase 6)

## Run it

```bash
docker compose up -d --build     # app on http://localhost:3000, MongoDB internal only
docker compose ps                # both "healthy"
docker compose logs -f app       # JSON logs
docker compose down              # keep data;  add -v to delete the MongoDB volume
```
Needs `MONGO_ROOT_PASSWORD` and `MONGO_APP_PASSWORD` in `.env` (see `.env.example`). The compose stack has its own MongoDB
volume: users from the `oauth-mongo` dev container are not there. `npm test` still uses the dev container on `127.0.0.1:27017`.

## Design and why

| Choice | Why |
| --- | --- |
| `.dockerignore` is an allow-list | A new secret file (`.env.local`, `*.pem`) can never enter the build context by accident. |
| Multi-stage build, `npm ci --omit=dev` | Jest, Supertest, tests and docs never ship. Smaller attack surface. |
| `npm ci --ignore-scripts` | Install scripts are how hijacked npm packages run code at install time. No prod dependency needs one. |
| `node:26.13.1-alpine`, exact tag | Same Node as dev; Alpine has far fewer OS packages (fewer CVEs) than Debian. |
| `apk upgrade` + npm/npx removed in the runtime stage | Trivy findings, see below. |
| `USER node`, files owned by root | No root in the container; the process can't modify its own code. |
| `CMD ["node", "src/server.js"]` | `npm start` wouldn't forward SIGTERM. |
| SIGTERM handler (`src/server.js`) | As PID 1, Node ignores SIGTERM and gets SIGKILLed after 10 s. Now: stop accepting, finish in-flight requests, close DB, exit 0. |
| `HEALTHCHECK` → `GET /health` | 200 only when MongoDB is connected. Uses Node's `fetch`: no curl/wget in the image. `/health` sits before logging and sessions, so probes don't flood logs or create sessions. |
| App port on `127.0.0.1:3000` | Compose's default `0.0.0.0` exposes the app to the whole LAN. |
| App: `read_only`, `tmpfs /tmp`, `cap_drop: ALL`, `no-new-privileges` | Even with code execution, nothing can be written or escalated. |
| MongoDB: no `ports:`, `internal` network | Not reachable from the host; no route to the internet. Only the app can talk to it. |
| MongoDB auth, `app` user with `readWrite` on its own DB (`docker/mongo-init.js`) | Least privilege: root is only used once, at volume init. |
| `NODE_ENV=development` in compose only | Local is plain http; production mode requires https (Secure cookies, `__Host-` prefix). The image defaults to production. |

## Verified

| Check | Result |
| --- | --- |
| Container user | `uid=1000(node)` |
| Write to `/app` | `Read-only file system` (and root-owned files) |
| Effective capabilities | `CapEff: 0000000000000000` |
| Dev dependencies / `.env` in image | none |
| Health | app and mongo `healthy`; app waits for mongo (`depends_on: service_healthy`) |
| Register + `/profile` through the container | 302, then 200 with the new user |
| MongoDB published ports | none |
| MongoDB → internet | blocked |
| Unauthenticated DB access | `Unauthorized` |
| `app` user: list databases | sees only `oauth-auth-lab` |
| `app` user: write another DB / create a user | `Unauthorized` |
| `docker compose stop app` | 0.9 s, exit 0, log `"msg":"shutting down","signal":"SIGTERM"` (without the handler: 10 s, exit 137) |

## Trivy (0.76.2, pinned)

The image is exported with `docker save` and scanned as a tar: no Docker socket mount (that gives the scanner root on the host).
```powershell
docker save -o logs\trivy\image.tar oauth-auth-lab:local
docker run --rm -v trivy-cache:/root/.cache/ -v "${PWD}\logs\trivy:/scan" aquasec/trivy:0.76.2 image --input /scan/image.tar --scanners vuln,secret
```

**First scan: 30 vulnerabilities (6 HIGH, 19 MEDIUM, 5 LOW), 0 secrets.**

| Where | Findings | Verdict / fix |
| --- | --- | --- |
| `/usr/local/lib/node_modules/npm/...` (undici, brace-expansion, ip-address, glob, minimatch, postcss-selector-parser) | 19, incl. all 6 HIGH | npm's own bundled deps, never run by the app. **Fixed by removing npm/npx** from the runtime image. |
| Alpine `libcrypto3`/`libssl3` 3.5.9-r0, `zlib` 1.3.2-r1 | 11 MEDIUM/LOW | Fixed packages already in Alpine's repo, newer than the base image. **Fixed by `apk upgrade`.** |
| Our 123 production npm packages | 0 | - |

**After the fixes: 0 vulnerabilities, 0 secrets.** `trivy config` on the Dockerfile: 27 checks passed, 0 failed.
Trivy has no compose scanner: `docker-compose.yml` is covered by the manual checks above.

## Accepted risks / later

- **Base image pinned by tag, not digest**: a re-pushed tag could change the image. Digest pinning + Dependabot updates in Phase 7.
- **`apk upgrade` makes builds less reproducible** (two builds on different days can differ). Accepted: security fixes win; CI rescans every build (Phase 7).
- **MongoDB passwords are env vars**: visible to anyone who can run `docker inspect`. Upgrade: Docker secrets files (`MONGO_INITDB_ROOT_PASSWORD_FILE`).
- **MongoDB container keeps default capabilities**: its entrypoint needs them to drop from root to the `mongodb` user. It is isolated by the internal network instead.
- **Image size 287 MB on disk**: upgraded OpenSSL files are a new layer on top of the old ones. Scanned content is the final filesystem.
