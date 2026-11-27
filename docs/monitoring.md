# Phase 9: monitoring

Three signals, each answering a different question:

| Signal | Where | Answers |
|---|---|---|
| Health check | `GET /health` (public port) | "Can this instance serve logins right now?" 200 only with MongoDB connected. Used by Docker `HEALTHCHECK` and platform probes. |
| Logs | pino JSON on stdout, audit events with a stable `event` name | "What happened, to whom, from where?" Per request, with ip/email/reason. |
| Metrics | `prom-client` on `METRICS_PORT` (internal only) | "How much, how often, is it getting worse?" Cheap numbers over time; alerts run on these. |

## Run it

```bash
docker compose --profile monitoring up -d --build
```

- Prometheus: http://127.0.0.1:9090 (Status → Targets, Alerts)
- Grafana: http://127.0.0.1:3001, user `admin`, password `GRAFANA_ADMIN_PASSWORD` from `.env`. Dashboard "oauth-auth-lab".
- Without `--profile monitoring` the stack is the same as before (app + MongoDB).

## Metrics

- `auth_events_total{event, method}`: incremented inside `audit()`, so every audit event (login success/failure,
  registration, logout, `security.csrf_blocked`, `security.rate_limited`) is also a metric with the same name.
- `mongodb_connected`: 1 or 0, read at scrape time (same signal as `/health`).
- Node defaults: CPU, memory, event-loop lag, GC.

**No IP, email or reason label.** Every distinct label value is a new time series: an attacker spraying random emails
would blow up Prometheus' memory (cardinality explosion). Metrics say *that* something is wrong; the audit logs say *who*.

## Security choices

- `/metrics` is **not** on the public app (test: `GET /metrics` → 404). It runs on its own port, reachable only by
  Prometheus on the Docker network, not published to the host. On a platform like Render only `PORT` is routed.
- Prometheus and Grafana: loopback-only ports, digest-pinned images, `read_only`, `cap_drop: ALL`, `no-new-privileges`.
- Grafana: admin password from `.env` (required), no sign-up, no anonymous access, no usage reporting, no plugin
  downloads at startup, `SameSite=Strict` cookie. Datasource and dashboard are provisioned from git, read-only.

## Alerts (`monitoring/alerts.yml`)

| Alert | Rule | Why |
|---|---|---|
| `FailedLoginSpike` (warning) | `sum(increase(auth_events_total{event="auth.login.failure"}[5m])) > 10` for 1m | Brute force or credential stuffing (or a broken login page). |
| `AppDown` (critical) | `up == 0 or mongodb_connected == 0` for 1m | Users can't log in: process gone, or running without its database. |

`for: 1m` = the condition must hold for a minute (Pending → Firing), so a short blip doesn't page anyone.
The login-failure series start at 0 on boot: `increase()` can't count the first event of a series that didn't exist.

## Verified (local, Nov 2026)

| Test | Result |
|---|---|
| `tests/metrics.test.js` (4 tests): counting, series at 0, `/metrics` 404 on the public app, internal server | Pass (42/42 total) |
| `curl 127.0.0.1:9464/metrics` from the host | Connection refused: not exposed |
| Prometheus target `app:9464` | `up` |
| Grafana API without login | 401 |
| 12 wrong passwords, 12 different emails, one IP | `FailedLoginSpike` Pending, then Firing after 1 min; audit logs show all 12 from one IP |
| `docker compose stop mongo` (app still running) | `/health` 503, `mongodb_connected=0`, `AppDown` Firing; back to 200 after restart |
| `docker compose stop app` | `up=0`, `AppDown` Firing |

Locally, every client IP in the logs is Docker's gateway (`172.18.0.1`): port publishing NATs all traffic. Behind a real
load balancer the same problem is solved with `trust proxy` (see `src/app.js`).

## Not done (on purpose)

- **No Alertmanager:** alerts are visible in Prometheus and Grafana but don't send email/Slack. In production, add
  Alertmanager (or Grafana contact points) with routing, grouping and silences.
- **No log aggregation (Loki/ELK):** logs stay in `docker compose logs`. Production would ship them to a central,
  append-only store so an attacker on the box can't erase them.
- **No per-IP alert:** done from logs, not metrics (cardinality). A SIEM rule like "≥5 `auth.login.failure` from one
  ip in 5 min" is the usual place.
