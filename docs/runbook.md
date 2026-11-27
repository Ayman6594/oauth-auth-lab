# Runbook

## Start / stop

| Task | Command |
|---|---|
| Start app + MongoDB | `docker compose up -d --build` |
| Start with monitoring | `docker compose --profile monitoring up -d --build` |
| Status (health) | `docker compose ps` |
| Stop (keep data) | `docker compose --profile monitoring down` |
| Restart the app only | `docker compose restart app` |
| Dev mode without Docker (app on host, Mongo in `oauth-mongo`) | `npm run dev` |

The app handles `SIGTERM`: stops accepting connections, finishes requests, closes MongoDB, exits (8 s hard limit).

## Environment variables

All documented in `.env.example`. Required: `BASE_URL`, `MONGODB_URI`, `SESSION_SECRET` (32+ chars).
In docker-compose, `MONGODB_URI`, `NODE_ENV` and `METRICS_PORT` are set by the compose file;
`MONGO_ROOT_PASSWORD`, `MONGO_APP_PASSWORD` (and `GRAFANA_ADMIN_PASSWORD` for monitoring) come from `.env`.
A provider is on only if its `*_CLIENT_ID` and `*_CLIENT_SECRET` are both set; its `*_CALLBACK_URL` must be on `BASE_URL`'s origin.

## Health checks

| Check | Healthy |
|---|---|
| `curl.exe -i http://localhost:3000/health` | `200 {"status":"ok"}` (503 = MongoDB not connected) |
| `docker compose ps` | `app` and `mongo` show `(healthy)` |
| http://127.0.0.1:9090/targets | `app:9464` is UP |
| http://127.0.0.1:9090/alerts | No firing alerts |

## Logs

```bash
docker compose logs app --since 30m
```

Useful audit events (`"audit":true`, field `event`):

| Event | Means |
|---|---|
| `auth.login.failure` | Wrong password, bad input, or rejected OAuth callback (`reason`: `invalid_credentials`, `email_in_use`, `iss_mismatch`, state/PKCE errors...) |
| `security.rate_limited` | A limiter blocked a request (`limiter`: `ip` or `account`) |
| `security.csrf_blocked` | Cross-site or header-less POST refused |
| `auth.login.success`, `auth.link`, `auth.register.*`, `auth.logout` | Normal activity |

Count failures by IP (Git Bash):

```bash
docker compose logs app --no-log-prefix | grep '"event":"auth.login.failure"' | grep -o '"ip":"[^"]*"' | sort | uniq -c | sort -rn
```

## Incidents

### Alert `FailedLoginSpike`
1. Group `auth.login.failure` by `ip` and `email` (command above).
2. One IP, many emails: credential stuffing. Many IPs, one email: targeted guessing (the account limiter is holding it).
3. Check `security.rate_limited` events: are the limiters triggering?
4. If it's real and persistent: block the IP at the proxy/firewall, and tell affected users to change their password.
   If all failures have reason `invalid_input` or come right after a deploy: the login page may be broken.

### Alert `AppDown`
1. `docker compose ps`. App not running → `docker compose logs app --tail 50` (config error? crash?), then `docker compose up -d`.
2. App running but `/health` 503 (`mongodb_connected=0`) → `docker compose ps mongo`, `docker compose logs mongo --tail 50`,
   `docker compose start mongo`. The app reconnects on its own.

### Google login missing after a restart
Logs show `google oidc discovery failed`. Google wasn't reachable at startup. Check network/DNS, then `docker compose restart app`.

### Users get 429 "Too many attempts"
Expected after 5 bad passwords for one email or 20 login/register attempts from one IP in 15 minutes.
Counters are in memory: a restart clears them (use only if you are sure it isn't an attack).

## Secret rotation

| Secret | How | Effect |
|---|---|---|
| `SESSION_SECRET` | Generate a new value, update `.env`, `docker compose up -d app` | All sessions become invalid: everyone logs in again. Do it after any suspected leak. |
| `GITHUB_CLIENT_SECRET` | GitHub → OAuth app → Generate a new client secret, update `.env`, restart, then delete the old secret | No user impact. |
| `GOOGLE_CLIENT_SECRET` | Google Cloud Console → Credentials → client → Add secret, update `.env`, restart, then disable the old one | No user impact. |
| `MONGO_APP_PASSWORD` | `docker compose exec mongo mongosh -u root -p` → `db.getSiblingDB('oauth-auth-lab').changeUserPassword('app', '<new>')`, update `.env`, `docker compose up -d app` | Short app restart. (The init script only runs on an empty volume.) |
| `GRAFANA_ADMIN_PASSWORD` | Grafana → Profile → Change password (the env var only applies on first start of an empty volume) | None. |

Generate values with:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

## Backups (local)

```bash
docker compose exec mongo sh -c 'mongodump -u root -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --db oauth-auth-lab --archive' > backup.archive
```

`backup.archive` contains password hashes: keep it out of git and off shared drives.
