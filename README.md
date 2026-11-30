# oauth-auth-lab

[![CI](https://github.com/Ayman6594/oauth-auth-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Ayman6594/oauth-auth-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A small Node.js login service built to learn authentication security end to end: local email/password accounts
(argon2id), "Sign in with Google" (OpenID Connect) and "Sign in with GitHub" (OAuth 2.0), with server-side sessions
in MongoDB. Around it: attacks run against it, automated tests, a hardened container, a CI pipeline with security
scanners, and Prometheus/Grafana monitoring.

## Why it exists

Login is where most web apps get breached: weak password storage, session theft, CSRF, OAuth mix-ups, brute force.
This project builds a login service in small phases, attacks it, fixes what broke, and writes down why each defense
exists. It is a learning lab for security, cloud and DevOps, not a product.

## Architecture

```mermaid
flowchart LR
  B[Browser] -->|HTTPS in prod| E[Express app]
  E --> H[Helmet headers + CSRF gate + rate limits]
  H --> P[Passport]
  P --> L[Local strategy<br/>argon2id]
  P --> G[Google strategy<br/>openid-client: OIDC + PKCE]
  P --> GH[GitHub strategy<br/>OAuth 2.0 + PKCE]
  G <-->|code exchange, ID token| GI[(accounts.google.com)]
  GH <-->|code exchange, profile| GHI[(github.com)]
  E -->|users| M[(MongoDB)]
  E -->|sessions: connect-mongo| M
  E -->|:9464 internal| PR[Prometheus] --> GR[Grafana]
```

Details, sequence diagrams and trust boundaries: [docs/architecture.md](docs/architecture.md).

## Stack

| Part | Why |
|---|---|
| Node.js 26, Express 5 | Small, widely used; Express 5 forwards async errors to the error handler. |
| Passport 0.7 | One interface for local + OAuth strategies; regenerates the session on login (session fixation). |
| openid-client 6 | Certified OIDC client: validates ID token signature, `iss`, `aud`, `exp`, nonce, PKCE. |
| passport-github2 | GitHub is OAuth 2.0 only (no ID token); supports `state` and PKCE. |
| node:crypto argon2id | Memory-hard password hashing built into Node, no native add-on to install. |
| MongoDB + Mongoose | User documents with unique indexes; also the session store. |
| express-session + connect-mongo | Server-side sessions: the cookie holds only a random ID, logout really ends the session. |
| helmet, express-rate-limit | Security headers (CSP, HSTS...) and brute-force limits. |
| pino, prom-client | JSON logs with audit events; Prometheus metrics. |
| Jest + Supertest | Tests run against a real MongoDB test database. |
| Docker, docker-compose | Same image locally, in CI and in a deploy; MongoDB isolated on an internal network. |
| GitHub Actions | Free CI: lint, tests, dependency audit, secret scan, image scan. |

## Features

- Register / log in with email + password (15+ characters, argon2id, no account enumeration).
- Log in with Google (OIDC) or GitHub (OAuth 2.0); link both to one account while logged in.
- Refuses to auto-link a new OAuth identity to an existing email (pre-account takeover defense).
- `GET /profile` (logged in only), `POST /auth/logout`, `GET /providers`, `GET /health`.
- Audit log event for every login, registration, logout, CSRF block and rate-limit hit.
- Prometheus metrics on an internal port, Grafana dashboard, two alerts (failed-login spike, app down).
- A provider whose env vars are empty is simply off; a Google outage at startup disables only Google login.

**Not implemented:** email verification, password reset, MFA, account deletion, a live deployment
(prepared and documented in [docs/deploy.md](docs/deploy.md), skipped because every free host wanted a payment card).

## How to use it

About 10 minutes. Works on Windows, macOS and Linux. Commands below work in PowerShell and in a macOS/Linux terminal
unless marked otherwise.

### 1. Install

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (free). This is all you need to run the app.
- [Node.js 26](https://nodejs.org/) only if you want to run the tests.

### 2. Get the code

Either click **Code → Download ZIP** on GitHub and unzip it, or:

```bash
git clone https://github.com/Ayman6594/oauth-auth-lab.git
```

Open a terminal in the project folder (`oauth-auth-lab`, or `oauth-auth-lab-main` from the ZIP).

### 3. Create your settings file

```bash
cp .env.example .env
```

Open `.env` in a text editor and give each of these a random value (run the command once per variable, paste the
result after the `=`):

- `SESSION_SECRET`, `MONGO_ROOT_PASSWORD`, `MONGO_APP_PASSWORD` (required)
- `GRAFANA_ADMIN_PASSWORD` (for the monitoring dashboards)

Windows PowerShell (no Node needed):

```powershell
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b).TrimEnd('=').Replace('+','-').Replace('/','_')
```

macOS / Linux:

```bash
openssl rand -base64 32 | tr '+/' '-_' | tr -d '='
```

Or, with Node installed (any OS):

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

`.env` is in `.gitignore`: your values stay on your machine. Leave the other variables empty.

### 4. Start it

```bash
docker compose --profile monitoring up -d --build
```

The first run downloads images and builds the app (a few minutes). Check that everything is up:

```bash
docker compose ps
```

`app` and `mongo` should say `healthy`. (Without `--profile monitoring` only the app and MongoDB start.)

### 5. Try it

1. Open http://localhost:3000, register with any email and a password of 15+ characters.
2. Open http://localhost:3000/profile: it shows your account. Log out, log back in.
3. Try a wrong password 6 times on one email: the account is locked for 15 minutes (brute-force defense).
4. Open Grafana at http://127.0.0.1:3001 (user `admin`, password = your `GRAFANA_ADMIN_PASSWORD`) → Dashboards →
   **oauth-auth-lab**: you'll see your logins and failures.
5. Open Prometheus at http://127.0.0.1:9090/alerts. Make more than 10 failed logins within 5 minutes (step 3
   counts; use two other emails, since each email locks after 5): `FailedLoginSpike` turns pending, then firing
   (about 1–2 minutes).

### 6. Optional: Google and GitHub login

The buttons appear only once you create your own OAuth apps (free) and put their keys in `.env`:

- **Google:** [Google Cloud Console](https://console.cloud.google.com/apis/credentials) → Create credentials →
  OAuth client ID → Web application. Redirect URI: `http://localhost:3000/auth/google/callback`.
  Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` and `GOOGLE_CALLBACK_URL` (same URI).
- **GitHub:** [Settings → Developer settings → OAuth Apps](https://github.com/settings/developers) → New OAuth App.
  Callback URL: `http://localhost:3000/auth/github/callback`.
  Set `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` and `GITHUB_CALLBACK_URL` (same URL).

Then restart: `docker compose --profile monitoring up -d`.

### 7. Optional: run the tests

Tests need Node.js and a MongoDB on `127.0.0.1:27017` (the test database is dropped on every run):

```bash
docker run -d --name oauth-mongo -p 127.0.0.1:27017:27017 mongo:8.3.17
```

```bash
npm ci
```

```bash
npm test
```

Expect `Tests: 44 passed`.

### 8. Stop or remove

Stop (your accounts and data are kept):

```bash
docker compose --profile monitoring down
```

Remove everything, including the database (cannot be undone):

```bash
docker compose --profile monitoring down -v
```

```bash
docker rm -f oauth-mongo
```

## Security decisions

| Area | What | Why |
|---|---|---|
| Passwords | argon2id, m=19 MiB, t=2, p=1 (OWASP minimum), PHC string format | GPU cracking of a stolen DB becomes very slow; parameters can be raised later. |
| Timing | Always hash before the DB insert (the unique index detects taken emails); dummy hash for unknown users; `timingSafeEqual` | Response time doesn't reveal which emails have accounts. |
| Input | Exactly two strings, email ≤ 254, password 15–128 chars; arrays/objects rejected | Blocks NoSQL operator injection and argon2 CPU/memory DoS with huge passwords. |
| Sessions | Server-side in MongoDB; only the user ID stored; regenerated on login; destroyed on logout | Stolen cookies stop working at logout; no session fixation. |
| Cookie | `HttpOnly`, `SameSite=Lax`, `Secure` + `__Host-` prefix in production, 8 h | JS can't read it, cross-site POSTs don't carry it, subdomains can't overwrite it. |
| CSRF | `Sec-Fetch-Site: same-origin`, or `Origin` = `BASE_URL`, on every non-GET; logout is POST | No tokens to manage; a foreign page can't forge these browser headers. |
| OAuth | `state`, PKCE S256, nonce (Google); `iss` checked (RFC 9207); exact callback URLs on our origin | Stops login CSRF, code injection/interception, ID token replay and IdP mix-up. |
| Account linking | Never auto-link by email; only verified provider emails stored | An attacker who pre-registers your email can't take over your Google login. |
| Headers | Helmet: CSP with scripts/styles/fonts from `'self'` only and no inline JS, HSTS, `nosniff`, `frame-ancestors 'self'`; Permissions-Policy | Injected scripts/styles don't run; other sites can't frame the page (clickjacking). |
| Rate limits | 300/15 min per IP on every route but `/health`; 20/15 min per IP on login+register; 5/15 min per account, reset after a good login | Caps floods (each OAuth callback calls Google/GitHub), slows brute force from one IP and password guessing across many IPs. |
| Errors | Clients get `internal_error` / `bad_request`; details go to the log | No stack traces or library messages leak. |
| Logs | Allow-listed request fields (no cookies, no query strings with OAuth codes) | Secrets never land in logs. |
| Metrics | Separate internal port; no IP/email labels | Metrics don't leak to the internet and can't be blown up by attacker-chosen values. |
| Container | Non-root, read-only filesystem, no capabilities, no npm in the image, digest-pinned bases | A compromised process can't change its code or escalate. |

Attack results: [docs/security-testing.md](docs/security-testing.md). Threat model: [docs/threat-model.md](docs/threat-model.md).

## CI/CD

`.github/workflows/ci.yml` runs on every push to `main` and every pull request:

| Job | Catches |
|---|---|
| lint | Code errors and unused variables (ESLint). |
| test | Broken auth flows and security regressions (Jest + Supertest with a real MongoDB service). |
| audit | Known-vulnerable production dependencies (`npm audit`, moderate+ fails). |
| secrets | API keys/passwords anywhere in the git history (Gitleaks). |
| image | HIGH/CRITICAL fixable CVEs and secrets in the built image, Dockerfile misconfigurations (Trivy). |
| codeql | Code-level vulnerabilities; skipped while the repo is private (needs paid GitHub Advanced Security). |

Actions are pinned to commit SHAs, scanner images to digests, the token is read-only. Dependabot proposes weekly
updates. Details: [docs/ci-cd.md](docs/ci-cd.md).

## Project tree

```text
src/
  server.js            entry point: connect DB, start app + metrics server, graceful shutdown
  app.js               Express pipeline: headers, /health, logs, CSRF gate, sessions, routes, error handler
  config.js            reads and validates env vars (fails fast on missing/unsafe values)
  security.js          Helmet/CSP, CSRF gate, rate limiters
  logger.js            pino logger, request logger, audit() events
  metrics.js           Prometheus counters/gauges and the internal /metrics server
  auth/passport.js     local, Google and GitHub strategies; OAuth account resolution
  auth/password.js     argon2id hash/verify
  models/User.js       user schema and unique indexes
  routes/auth.js       /auth/register, /login, /logout, OAuth routes
public/                static page (no inline JS, CSP-compatible)
tests/                 Jest + Supertest suites (44 tests)
attacks/               lab-only attack demos (CSRF page, hash-cost benchmark)
monitoring/            Prometheus config + alert rules, Grafana provisioning + dashboard
docker/mongo-init.js   creates the least-privilege `app` DB user
Dockerfile             multi-stage, non-root runtime image
docker-compose.yml     app + MongoDB (+ Prometheus/Grafana profile)
render.yaml            Render Blueprint (prepared, not deployed)
.github/               CI workflow and Dependabot config
docs/                  concepts, attacks, containers, CI/CD, deploy, monitoring, architecture, runbook, threat model
```

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Missing required env var ...` or `SESSION_SECRET must be...` at startup | `.env` not filled in. Set the variable (32+ random characters for the secret). |
| `GOOGLE_CALLBACK_URL must be an absolute URL on ...` | The callback's origin differs from `BASE_URL`. Use the same scheme, host and port. |
| Google shows `redirect_uri_mismatch` | The callback URL in Google Cloud Console must match `GOOGLE_CALLBACK_URL` exactly (GitHub is looser on localhost ports). |
| `google oidc discovery failed: google login disabled` in logs | No DNS/network to accounts.google.com at startup. Local and GitHub login still work; restart once online. |
| `{"error":"forbidden"}` on a POST from curl | The CSRF gate. Send `-H "Origin: http://localhost:3000"` (browsers send it automatically). |
| `Too many attempts. Try again in 15 minutes.` | Rate limit. Wait, or restart the app (counters are in memory). |
| `curl` in PowerShell behaves oddly | PowerShell 5.1 aliases `curl` to `Invoke-WebRequest`. Use `curl.exe`. |
| Log file looks like binary / grep finds nothing | `Tee-Object` in PowerShell 5.1 writes UTF-16. Use `grep -a`, or read logs with `docker compose logs`. |
| `npm test` hangs or fails to connect | No MongoDB on 127.0.0.1:27017. Start the `oauth-mongo` container (How to use it, step 7). |
| Port 3000/3001/9090 already in use | Another stack or dev server is running. `docker compose ps`, stop it, or change the host port. |

## What I learned

- OAuth 2.0 is authorization; OIDC adds authentication (the ID token). GitHub has no ID token, so its `iss` check and
  verified-email handling are done by hand.
- `state`, PKCE and nonce each stop a different attack; the Back button doesn't "replay" a code, it starts a new flow.
- Auto-linking accounts by email is a takeover bug, not a convenience.
- A scanner can be blocked by your own defenses: ZAP's POSTs all hit the CSRF gate, so login injection was tested by hand.
- In-memory rate limits reset on every restart: fine for one instance, wrong for a cluster.
- Most container CVEs came from npm itself, which the runtime never used. Removing it took Trivy from 30 findings to 0.
- "Free tier" and "no card needed" are different things. With a card on file, overages can be billed.
- Metrics say *that* something is wrong; logs say *who*. High-cardinality labels (IP, email) belong in logs.

## License

[MIT](LICENSE): free to use, copy and change, as long as the copyright notice is kept.
