# Threat model

STRIDE threat model of `oauth-auth-lab` at commit after Phase 9 (Nov 2026), written from the code.
Status: **confirmed** = verified in code and by a test or a real request; **suspected** = likely, not verified;
**N/A** = does not apply. Test names refer to `tests/*.test.js`; attack results to [security-testing.md](security-testing.md).

## 1. Scope and assets

**In scope:** the Express app (`src/`, `public/`), its MongoDB data, the Docker image and compose stack (including
Prometheus/Grafana), the CI pipeline (`.github/`), and the OAuth integrations with Google and GitHub.
**Out of scope:** Google's and GitHub's own security, the developer's PC and browser, Docker Desktop, a hosting
platform (no live deployment exists; `render.yaml` is prepared only).

| Asset | Where | Why it matters |
|---|---|---|
| User passwords (in transit) | Login/register form bodies | Reused passwords unlock other sites. |
| Password hashes | `users.passwordHash` (MongoDB) | Offline cracking if the DB leaks. |
| Session cookies / session IDs | Browser cookie `sid` / `__Host-sid`, `sessions` collection | A stolen session = logged in as the user. |
| OAuth client secrets, `SESSION_SECRET`, DB passwords | `.env` (dev), platform env vars (prod) | Impersonate the app to Google/GitHub, forge sessions' signatures, read the DB. |
| Provider tokens | Memory only, during the callback | Access to the user's Google/GitHub profile. Not stored. |
| User PII | `users.email`, `displayName`; emails in audit logs | Privacy, phishing targets. |
| Audit logs | stdout → `docker compose logs` | Evidence of attacks; contain IPs and attempted emails. |

## 2. Trust boundaries

```mermaid
flowchart LR
  subgraph Internet["Internet (untrusted)"]
    U[User browser / attacker]
    G[Google OIDC]
    GH[GitHub OAuth]
  end
  subgraph Host["Docker host"]
    APP[Express app :3000<br/>metrics :9464 internal]
    M[(MongoDB<br/>internal network)]
    PR[Prometheus / Grafana<br/>127.0.0.1 only]
  end
  subgraph CI["GitHub (CI)"]
    GA[Actions runner]
    REPO[(Private repo)]
  end
  PLAT[Hosting platform<br/>not deployed]
  U -- "B1: HTTP(S): forms, cookies, headers, query" --> APP
  U -- "B2: browser redirects" --> G & GH
  G & GH -- "B2: callback code/state/iss via browser" --> APP
  APP -- "B3: back-channel token exchange (TLS)" --> G & GH
  APP -- "B4: DB credentials" --> M
  PR -- "B5: scrape" --> APP
  REPO -- "B6: code, Dependabot PRs" --> GA
  REPO -. "B7: deploy (prepared)" .-> PLAT
```

| Boundary | Crossing | Control |
|---|---|---|
| B1 browser → app | All user input | Input validation, CSRF gate, rate limits, CSP, cookie flags |
| B2 IdP → app via browser | `code`, `state`, `iss` | state + PKCE + nonce + iss checks |
| B3 app → IdP | Client secret, code, verifier | TLS, secrets from env |
| B4 app → MongoDB | Queries | `app` user with `readWrite` on one DB, internal network |
| B5 Prometheus → app | Metrics | Separate port, Docker network only |
| B6 repo → CI | Code from pushes/PRs | Read-only token, pinned actions, no secrets in CI |
| B7 repo → platform | Image + env vars | Deploy only after CI passes (`render.yaml`), not live |

## 3. Attack surface

| Method | Path | Auth | Input | Code |
|---|---|---|---|---|
| GET | `/` , `/app.js` | No | none (static) | `src/app.js:56` |
| GET | `/health` | No | none | `src/app.js:30` |
| GET | `/providers` | No | none | `src/app.js:65` |
| GET | `/profile` | Session | cookie | `src/app.js:59` |
| POST | `/auth/register` | No | `email`, `password` (form) | `src/routes/auth.js:52` |
| POST | `/auth/login` | No | `email`, `password` (form) | `src/routes/auth.js:73` |
| POST | `/auth/logout` | Session (optional) | cookie | `src/routes/auth.js:90` |
| GET | `/auth/google`, `/auth/github` | No (links if logged in) | none | `src/routes/auth.js:120` |
| GET | `/auth/google/callback`, `/auth/github/callback` | Session with flow state | `code`, `state`, `iss`, `error` | `src/routes/auth.js:121` |
| GET | `:9464/metrics` | Network position | none | `src/metrics.js:31` |

- **Cookies:** one session cookie (`sid` dev, `__Host-sid` prod).
- **Headers read:** `Sec-Fetch-Site`, `Origin` (CSRF gate), `X-Forwarded-*` (prod only, 1 hop: `src/app.js:24`), `Host` (not used for URLs: test "a Host header cannot change the redirect_uri").
- **Env vars:** see `.env.example`; validated at startup in `src/config.js`.
- **Ports:** 3000 (app), 27017 (Mongo, not published in compose), 9464 (internal), 9090/3001 (monitoring, loopback).
- **Dependencies (prod):** express, express-session, connect-mongo, mongoose, passport, passport-local, passport-github2, openid-client, helmet, express-rate-limit, pino, pino-http, prom-client. `npm audit --omit=dev`: 0 findings (CI gate).

## 4. STRIDE

| Category | Threat | How it applies here | L | I | Mitigation (file ref) | Gap | Status |
|---|---|---|---|---|---|---|---|
| Spoofing | Password guessing / credential stuffing | Public login form | H | H | IP limiter 20/15 min `src/security.js:58`, account limiter 5/15 min `src/security.js:69`, generic errors, argon2id | Limits in memory (reset on restart, per instance); no MFA, no breached-password check | confirmed (tests rate-limit, Attack 6) |
| Spoofing | Session hijacking | Stolen cookie | M | H | `HttpOnly`, `SameSite=Lax`, `Secure` + `__Host-` in prod `src/app.js:47-50`, 8 h lifetime, CSP | No idle timeout; no binding to device | confirmed |
| Spoofing | Session fixation | Attacker plants a session ID | L | H | Passport 0.7 regenerates on `req.login` | none | confirmed (test "login issues a NEW session id") |
| Spoofing | OAuth login CSRF / code injection | Attacker's code in victim's browser | M | H | `state` + PKCE (GitHub `src/auth/passport.js:106-107`, Google openid-client + `:65`) | none | confirmed (tests missing/tampered state, no session) |
| Spoofing | IdP mix-up | Response from another issuer | L | H | GitHub `iss` check `src/routes/auth.js:109`; Google `iss` by openid-client; per-provider callbacks | Missing `iss` allowed for GitHub | confirmed (test "wrong issuer") |
| Spoofing | Pre-account takeover | Attacker registers victim's email first | M | H | No auto-link by email `src/auth/passport.js:53`; only verified emails `:91`, `:113` | No email verification for local accounts (see DoS below) | confirmed (test "REFUSES a new identity...") |
| Spoofing | Forged session cookie | Attacker crafts a session ID | L | H | Signed cookie, `SESSION_SECRET` ≥ 32 chars enforced `src/config.js:7` | none | confirmed |
| Tampering | CSRF on login/register/logout/link | Cross-site form POST | M | M | `sameOriginOnly` `src/security.js:31`, logout POST-only, linking needs `state` | none | confirmed (Attack 1-2, security tests) |
| Tampering | NoSQL operator injection | `email[$ne]=x` | M | H | `extended:false` parser `src/app.js:36`, string-only `readCredentials` `src/routes/auth.js:43` | none | confirmed (manual test, Attack 7 notes) |
| Tampering | Redirect URI manipulation | Attacker changes `redirect_uri` | M | H | Fixed callback from env, origin checked `src/config.js:20`; provider-side allow-list | GitHub accepts any port on loopback (provider behavior, dev only) | confirmed (Attack 5) |
| Tampering | Supply chain | Malicious dependency/action update | M | H | Lockfile, `npm ci --ignore-scripts`, SHA-pinned actions, digest-pinned images, Dependabot 7-day cooldown, audit gate | `passport-github2` 0.1.12 has had no release in years | suspected (maintenance risk) |
| Repudiation | User denies an action / attacker covers tracks | Logins, links, logouts | M | M | Audit events with ip, userId, method `src/logger.js:22` | Logs only in container stdout: no central, append-only store, no retention policy | confirmed (gap) |
| Info disclosure | Account enumeration | Register/login responses or timing | M | M | Same redirect for all failures; always hash before creating (unique index decides); dummy hash `src/auth/passport.js:26` | none | confirmed (tests "identical response", "no account enumeration") |
| Info disclosure | Password hashes leak | DB dump | L | H | argon2id m=19 MiB t=2 p=1 `src/auth/password.js` | none | confirmed |
| Info disclosure | Secrets in git / image / logs | `.env`, tokens in logs | M | H | `.gitignore`, Gitleaks on full history, Trivy secret scan, log serializers drop cookies + query strings `src/logger.js:11` | none in repo; Atlas password was shared in chat (outside repo, owner to rotate/delete) | confirmed |
| Info disclosure | Error details | Stack traces | L | M | Generic JSON errors `src/app.js` error handler | none | confirmed (413 test) |
| Info disclosure | Metrics leak | `/metrics` on the internet | M | L | Separate port, not published `src/metrics.js:31` | none | confirmed (test + host curl refused) |
| Info disclosure | PII in logs | Attempted emails on failures | H | L | Needed for detection | No retention limit/masking | confirmed (accepted) |
| DoS | argon2 CPU/memory exhaustion | Many logins with long passwords | M | M | 128-char cap, 10 kB body, IP limiter | Distributed attack still runs 19 MiB hashes in parallel | suspected |
| DoS | Account lockout | 5 bad attempts lock a victim for 15 min | M | L | Lockout is temporary, reset on success | Attacker can keep a victim locked out | confirmed (by design) |
| DoS | Email squatting | Attacker registers victim's email; victim's Google/GitHub sign-up then refused | L | L | Refusal is the safe choice | No email verification / reclaim flow | confirmed (by design) |
| DoS | Request flood (OAuth callbacks, session lookups) | Many requests from one IP to any route | M | M | General limiter 300/15 min per IP on all routes but `/health` `src/security.js:49` | Distributed floods; in-memory counters | confirmed (rate-limit test; CodeQL js/missing-rate-limiting closed) |
| DoS | IdP outage at startup | Google unreachable | M | M | Google disabled, rest keeps working `src/auth/passport.js` | No retry until restart | confirmed (startup test) |
| Elevation | Privilege escalation in app | Roles/admin | — | — | No roles exist | — | N/A |
| Elevation | Container escape / code rewrite | RCE in Node | L | H | Non-root, read-only FS, `cap_drop ALL`, no-new-privileges, no npm in image | none | confirmed (Phase 6 checks) |
| Elevation | DB privilege abuse | App compromised | L | H | `app` user: `readWrite` on one DB only | none | confirmed |

## 5. OAuth / auth checks

| Check | Status | Evidence |
|---|---|---|
| `state` generated, bound to session, verified | confirmed | `src/auth/passport.js:64,106`; tests "missing state", "tampered state", "callback without any session" |
| `nonce` sent and checked (Google) | confirmed in code | `src/auth/passport.js:65`; openid-client verifies the ID token nonce. Live Google login worked in Phase 2/4; no automated test with a real ID token |
| PKCE S256 | confirmed | GitHub `pkce: true` + test "sends state + PKCE (S256)"; Google: openid-client default |
| Exact redirect URI | confirmed | Callback from env, origin = `BASE_URL` `src/config.js:20`; Google exact match (Attack 5); GitHub loopback any-port is provider behavior |
| Token storage | confirmed | Provider tokens never stored (`src/auth/passport.js` verify callbacks); session holds only the user ID |
| Session fixation | confirmed | Test "login issues a NEW session id" |
| CSRF on state-changing routes | confirmed | `sameOriginOnly` before sessions/routes; logout POST; linking requires valid `state` |
| Open redirect | N/A | No `returnTo`/`next` parameter; all redirects are fixed paths (`src/routes/auth.js`) |
| Account-linking takeover | confirmed | `email_in_use` refusal, only verified provider emails; tests in `oauth.test.js` |
| Brute force / stuffing | confirmed | Two limiters, generic errors; `FailedLoginSpike` alert (Phase 9) |
| Password hashing | confirmed | argon2id m=19456, t=2, p=1, 16-byte salt, PHC format; test checks the hash format |
| Logout / revocation | confirmed | `req.logout` + `session.destroy` + `clearCookie` `src/routes/auth.js:90-101`; test "logout only works as POST and destroys the session" |

## 6. Detection

| Threat | Signal |
|---|---|
| Brute force / stuffing | `auth.login.failure` (ip, email, reason) and `security.rate_limited`; metric `auth_events_total{event="auth.login.failure"}`, alert `FailedLoginSpike` |
| OAuth tampering / mix-up | `auth.login.failure` with `method` google/github and `reason` (state/PKCE errors, `iss_mismatch`), plus a `warn` "oauth callback rejected" |
| Pre-account takeover attempt | `auth.login.failure` reason `email_in_use` / `identity_linked_elsewhere` |
| CSRF attempts | `security.csrf_blocked` (path, Sec-Fetch-Site, origin) |
| Mass registration | `auth.register.*` rate by ip; `security.rate_limited` limiter `ip` |
| Availability | `/health` 503, `mongodb_connected=0`, `up=0`, alert `AppDown` |
| Server errors | `level:50` "unhandled error" lines with request id |

## 7. Hardening backlog (risk, then effort)

| # | Item | Risk | Effort |
|---|---|---|---|
| 1 | MFA (TOTP/WebAuthn) for local accounts | H | M |
| 2 | Shared rate-limit store (MongoDB/Redis) before running more than one instance | H (when scaled) | S |
| 3 | Breached-password check (k-anonymity range API) at registration | M | S |
| 4 | Central, append-only log store with retention; mask emails after N days | M | M |
| 5 | Email verification for local accounts (fixes email squatting) | M | M |
| 6 | Progressive delays / CAPTCHA when `FailedLoginSpike` fires (instead of only hard lockout) | M | M |
| 7 | Idle session timeout (rolling cookie) on top of the 8 h absolute limit | L | S |
| 8 | Replace or vendor-review `passport-github2` | L | M |
| 9 | Retry Google discovery in the background | L | S |
| 10 | Measure the proxy hop count on the real platform before trusting `X-Forwarded-For` | M (when deployed) | S |

## 8. Residual risk (accepted)

- **In-memory rate limits:** fine for one local instance; documented `shortcut:` in `src/security.js`.
- **Account lockout DoS (15 min):** better than unlimited guessing for a lab with no MFA.
- **No email verification:** squatting only blocks sign-up, never grants access.
- **Emails of failed logins in logs:** needed to detect targeted attacks; logs stay local.
- **ZAP coverage gap:** the CSRF gate blocked all of ZAP's POSTs; injection on login was tested by hand only.
- **Dev-only npm audit findings** (not in the image); production dependencies are clean.
- **Not deployed:** HTTPS, HSTS, `__Host-` cookie and `trust proxy` were verified locally in production mode only.

## 9. OWASP Top 10 (2021) mapping

| OWASP | Findings here |
|---|---|
| A01 Broken Access Control | `/profile` requires a session; account-linking refusals; CSRF gate; no open redirect |
| A02 Cryptographic Failures | argon2id, signed session cookie, Secure/HSTS in prod, tokens not stored |
| A03 Injection | NoSQL operator injection blocked by string-only input; CSP against XSS; fixed error messages in `public/app.js` |
| A04 Insecure Design | Pre-account takeover refusal, no enumeration; gaps: no MFA, no email verification |
| A05 Security Misconfiguration | Helmet headers, no `x-powered-by`, config fail-fast, hardened containers, loopback-only ports |
| A06 Vulnerable Components | `npm audit` + Trivy gates, Dependabot; `passport-github2` maintenance risk |
| A07 Identification and Authentication Failures | Rate limits, lockout, session fixation defense, logout revocation, state/PKCE/nonce |
| A08 Software and Data Integrity Failures | SHA-pinned actions, digest-pinned images, lockfile, `--ignore-scripts`, ID token signature checks |
| A09 Security Logging and Monitoring Failures | Audit events + metrics + 2 alerts; gap: no central/immutable log store |
| A10 SSRF | N/A: the only outbound calls go to fixed Google/GitHub URLs, never to user-supplied URLs |

## 10. Final review (Phase 10)

Whole-repo pass for bugs, security holes, leftover secrets and unneeded code.

| Finding | Action |
|---|---|
| Registration race: two parallel sign-ups for one email both passed the `exists()` check; the loser hit the unique index and got a **500** | **Fixed**: the unique index decides (`E11000` → normal `email_exists` failure). Test "two simultaneous registrations..." failed first, passes now |
| Secrets: Gitleaks over the full git history, search for the Atlas host/connection string and OAuth client IDs in all commits | Clean. `.env`, logs and scan artifacts are gitignored |
| Unneeded code: `registry` exported but used only inside `src/metrics.js`; empty `tests/.gitkeep` | **Removed** (export dropped, file deleted) |
| `npm audit` (dev only): 18 moderate in Jest's `glob`/`minimatch` | Accepted: not in the image; the only fix is a Jest major downgrade |
| `shortcut:` comments (in-memory rate limits, no Google discovery retry) | Kept, listed in the backlog (§7) |
| Remaining risks | §7 backlog and §8 residual risk |

Outside the repo (owner actions): rotate or delete the Atlas `app-prod` user and the `0.0.0.0/0` access rule, and
uninstall the Render and Back4app GitHub Apps.
