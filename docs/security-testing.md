# Security testing (Phase 4)

Attacks run against this app on localhost only. Each section: the attack, the result, the fix, and the log line that detects it.
Audit lines are pino JSON; filter with `"audit":true`.

## Part 1 (summary)

- **Hash cost**: `attacks/hash-cost.mjs` benchmarks argon2id (m=19 MiB, t=2, p=1) per guess.
- **CSRF**: `attacks/csrf.html` (opened from `file://`) → login/logout POSTs blocked with 403, event `security.csrf_blocked`.
- **Session fixation**: the session ID changes on login (Passport 0.7 `req.login` regenerates the session).

## Attack 4: OAuth callback tampering

**Why it matters.** The callback is where the app turns a `code` into a logged-in user. If it accepts a code it didn't ask
for, an attacker can log a victim into the attacker's account (login CSRF) or inject a stolen code.

**Attack.** For each provider, a fresh flow (`GET /auth/<p>` with a cookie jar, to get a session and a real `state`), then a forged callback:

| Case | GitHub | Google |
| --- | --- | --- |
| no session, no state | `Unable to verify authorization request state.` | `Unable to verify authorization request state` |
| session, `state` missing | `Invalid authorization request state.` | ClientError: `response parameter "state" missing` |
| session, `state` tampered | `Invalid authorization request state.` | ClientError: `unexpected "state" response parameter value` |
| valid `state`, forged `code` | `Failed to obtain access token` (GitHub refused the code) | `invalid_grant` (Google refused the code) |
| replay of the same URL | `Unable to verify ...` (state already used) | `Unable to verify ...` (state already used) |
| Google only: `iss=https://evil.example` | – | ClientError: `unexpected "iss" (issuer) response parameter value` |

Every case: `302 → /?error=oauth`, no session created.

**What protects us.**
- `state` is stored in the session and is **single-use**: the libraries delete it *before* comparing, so even a failed attempt burns it. A replayed callback URL always fails.
- **PKCE**: the `code_verifier` lives in the server session, so a stolen `code` is useless without it.
- **`iss` check (RFC 9207, Google only)**: Google advertises `authorization_response_iss_parameter_supported`, so openid-client requires `iss` in the callback and rejects a wrong one. This stops IdP mix-up attacks. GitHub sends `iss` too, but `passport-github2` doesn't check it.
- The IdP itself rejects unknown codes (`invalid_grant`). Reused real codes never reach the IdP: the `state` check fails first.

**Browser "replay" (lesson).** Pressing Back after a real login doesn't replay the callback: its 302 isn't a history entry, so the browser
lands on `/auth/<p>`, which starts a **new** flow (new state, new code, silent re-consent). The log proves it: every callback follows a fresh `GET /auth/<p>`.
A true replay needs the exact callback URL (DevTools Network with "Preserve log"); in this app it takes the same path as the curl replay above.

**Fix.** No vulnerability. One **detection** gap fixed in `src/routes/auth.js`: the audit `reason` used `err.code`, so for Google "state missing",
"state tampered" and "evil issuer" all logged the same `OAUTH_INVALID_RESPONSE`. It now logs the IdP error (`err.error`, e.g. `invalid_grant`),
else the underlying cause (openid-client wraps the detail in `err.cause`), else the message. Verified: each case above now logs its own reason.

**Detection.**
```json
{"audit":true,"event":"auth.login.failure","method":"google","reason":"unexpected \"state\" response parameter value"}
{"audit":true,"event":"auth.login.failure","method":"google","reason":"unexpected \"iss\" (issuer) response parameter value"}
```
Alert idea: several `auth.login.failure` with `method` google/github from one IP in a few minutes.

## Attack 5: redirect_uri manipulation

**Why it matters.** The IdP sends the `code` to `redirect_uri`. If an attacker can point it at their own host, they receive the victim's code.

**Attack and result.**
- **Our app**: `GET /auth/<p>` with `Host: evil.example` or `X-Forwarded-Host: evil.example` → `redirect_uri` stays `http://localhost:3000/auth/<p>/callback`. It comes from `.env` (`*_CALLBACK_URL`, checked at startup to be on `BASE_URL`), never from request headers.
- **Google (exact match)**:

  | redirect_uri | result |
  | --- | --- |
  | `https://evil.example/cb` | `invalid_request` (also not a registered URI) |
  | `.../auth/google/callback/extra` | `redirect_uri_mismatch` |
  | `.../auth/google/callback/` (trailing slash) | `redirect_uri_mismatch` |
  | `http://LOCALHOST:3000/auth/google/callback` | accepted (hostnames are case-insensitive: same URI) |
  | exact registered URI | accepted |

- **GitHub**: shows its login page before checking `redirect_uri`, so tested in a signed-in browser:

  | redirect_uri | result |
  | --- | --- |
  | `https://evil.example/cb` | "The redirect_uri is not associated with this application" |
  | `http://localhost:3001/auth/github/callback` | **accepted**: GitHub redirected a real code to port 3001 |
  | `http://localhost:3000/` | rejected |
  | `.../auth/github/callback/extra` | rejected (GitHub documents a subpath rule; it was not applied for this app) |
  | `.../auth/github/callback/../../profile` | rejected |

**Finding: any port on loopback (GitHub, dev only).** For loopback callbacks GitHub ignores the port (RFC 8252 rule for native apps).
On a dev machine, any local process listening on another port receives a code for the signed-in user's GitHub account.
Not an account takeover here: redeeming the code needs our `client_secret`, and injecting it into our callback makes us redeem it with
`redirect_uri=...:3000/...`, which RFC 6749 §4.1.3 requires the IdP to reject because it differs from the authorize request (not verified against GitHub).
Does not apply in production, where the callback is `https://<domain>`.
GitHub also sends `iss=https://github.com/login/oauth` (RFC 9207) on the callback; `passport-github2` doesn't check it (Google's `iss` is checked).

**Fix.** Nothing to change in code. Defense rules this app follows:
- Register the **full** callback path, never just the origin.
- Keep nothing under the callback path that could leak the URL (open redirects, user content, third-party scripts: the code would leak via `Referer`). Unknown paths return a JSON 404.
- Use a separate GitHub OAuth app for production with an `https` callback, so the loopback rule never applies to real users.
- PKCE makes a leaked code useless without the session's `code_verifier`.

**Detection.** The app never sees a request to `evil.example`; the IdP blocks it. On our side: unexpected paths under the callback show up as `404` in the request log (`"path":"/auth/github/callback/extra"`, `"statusCode":404`).

## Attack 6: brute force on POST /auth/login

**Why it matters.** Login is the one endpoint where an attacker can guess at scale (credential stuffing, password spraying).

**Attack.** With a fresh process:
- 7 guesses for one account, with case/space variants (`VICTIM@lab.test`, `" victim@lab.test"`, ...) → `302 ×5`, then `429 ×2` (`limiter:"account"`).
  The email is normalized **before** the limiter, so variants share one counter.
- 15 guesses on rotating emails with a fake `X-Forwarded-For` per request → `302` until the IP's 20th request, then `429` (`limiter:"ip"`).
  The fake header is ignored because `trust proxy` is off in dev (and set to exactly 1 hop in production).

**Finding.** During the first run, `node --watch` restarted the app mid-attack (spurious change event in `node_modules`), which
**reset the in-memory counters**: 22 guesses, zero 429s. Same thing happens on every deploy or crash, and with 2+ instances each one has its own counters.

**Fix.** Accepted risk for the lab, already marked `shortcut:` in `src/security.js`. Upgrade when deploying: a shared store
(MongoDB or Redis) for express-rate-limit, so counters survive restarts and are shared between instances.

**Detection.**
```json
{"audit":true,"event":"auth.login.failure","method":"local","reason":"invalid_credentials","email":"victim@lab.test"}
{"audit":true,"event":"security.rate_limited","path":"/login","limiter":"account"}
```
Alert ideas: many `auth.login.failure` for one `email` from many IPs (spraying / botnet); many distinct emails from one IP (stuffing).

## Attack 7: OWASP ZAP scan

**Why it matters.** A scanner covers the broad, boring checks (headers, cookies, info leaks, injection probes on every crawled URL) that manual testing skips.

**Attack.** Official image, crawl + active scan, report in `logs/zap/` (gitignored):
```powershell
docker run --rm -v "${PWD}\logs\zap:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap-full-scan.py -t http://host.docker.internal:3000 -m 2 -I -r zap-report.html -J zap-report.json
```
Result: **0 FAIL, 5 WARN, 137 PASS** (SQL/NoSQL injection, XSS, path traversal, SSTI, command injection... all pass).

**Triage.**

| Alert | ZAP risk | Verdict | Why |
| --- | --- | --- | --- |
| CSP: `style-src 'unsafe-inline'`, wildcard `style-src`/`font-src https:` [10055] | Medium | **True positive → fixed** | Helmet defaults. We use no inline styles or external fonts; injected CSS can exfiltrate page data. Now `style-src 'self'`, `font-src 'self'`. |
| Permissions-Policy not set [10063] | Low | **True positive → fixed** | Helmet doesn't set it. Now denies camera, microphone, geolocation, payment, usb. |
| Absence of anti-CSRF tokens [10202] | Medium | **False positive** | ZAP looks for a token field. CSRF is blocked with Fetch Metadata + `Origin` (`sameOriginOnly`), proven in Part 1 and by ZAP's own 740 POSTs all getting 403. |
| Bypassing 403 [40038] | Medium | **False positive** | Express ignores `X-Original-URL`/`X-Rewrite-URL`. Rechecked by hand: POSTs with those headers still get 403; `GET /` just returns the normal page, which ZAP read as a bypass. |
| Cross-Origin-Embedder-Policy missing [90004] | Low | **Accepted risk** | COEP is for cross-origin isolation (SharedArrayBuffer, high-precision timers), which the app doesn't use. `require-corp` would break cross-origin images (e.g. Google/GitHub avatars) later. |
| Informational: auth request / session cookie identified, cache headers, user-agent fuzzer, "suspicious comment" in `app.js` | Info | No action | Descriptive only. The comment is a security note ("never echo query-string content"), not a leak. |

**Coverage gap (important).** All 740 of ZAP's POSTs (`/auth/login`, `/auth/register`, `/auth/logout`) were stopped by the CSRF gate,
because ZAP doesn't send `Origin`. So the active scan never reached the login/register handlers. Covered by hand instead (valid `Origin`):
`email[$ne]=x&password[$ne]=x`, `email[$gt]=`, duplicate `email` params, `{"$ne":null}` as a string, and a JSON body → all `302 /?error=login`,
audit `reason:"invalid_input"`. The urlencoded parser runs with `extended:false` (no nested objects), there is no JSON parser, and
`readCredentials` accepts only strings. Even with `Origin` set, the 20/15 min IP limiter would cap a scanner on these endpoints: a deeper
handler scan needs a staging profile with its own limits, never weakened limits in the real app.

**Verification.** After the fixes, `zap-baseline.py` (passive) no longer reports the CSP or Permissions-Policy alerts.

**Detection.** A scan is loud: hundreds of `security.csrf_blocked` from one IP in minutes, plus 404s on probe paths (`/robots.txt`, `/sitemap.xml`, `/.git`).
```json
{"audit":true,"event":"security.csrf_blocked","ip":"::ffff:127.0.0.1","path":"/auth/register"}
```

## Other findings / backlog

Fixed in Phase 5, each with a test in `tests/`:
- **Startup depended on Google**: one DNS failure (`ENOTFOUND accounts.google.com`) crashed the whole app. Now only Google is disabled
  (logged at error level); local and GitHub login keep working. Still open: no background retry, Google comes back on the next restart.
- **`auth.link` logged when nothing was linked**: `resolveOAuthUser` now reports `{ linked: true }` only when it adds an identity.
- **Account limiter not reset after a successful login**: now reset, so one typo after logging in doesn't lock the user out.
- **GitHub `iss` not checked**: a wrong issuer is now rejected (`reason:"iss_mismatch"`) before any token request.
- **Oversized body (413) answered as 500 and logged as an error**: 4xx from libraries keep their status, return `bad_request` and log at warn.

Still open:
- Rate-limit counters are in memory (reset on restart, not shared). See Attack 6.
- Dev-only `npm audit` findings (18 moderate, `glob`/`minimatch` via Jest); production dependencies: 0. Phase 7 (Dependabot + audit job).
