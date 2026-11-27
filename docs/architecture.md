# Architecture

## Components

| Component | Code | Role |
|---|---|---|
| Express app | `src/app.js`, `src/server.js` | HTTP pipeline, static page, JSON endpoints, graceful shutdown. |
| Config | `src/config.js` | Reads env vars once; refuses to start with missing secrets, a short `SESSION_SECRET`, http in production or a callback URL on another origin. |
| Security middleware | `src/security.js` | Helmet (CSP, HSTS...), Permissions-Policy, CSRF gate, IP and account rate limiters. |
| Passport strategies | `src/auth/passport.js` | Local (argon2id), Google (OIDC via openid-client), GitHub (OAuth 2.0 via passport-github2); account resolution. |
| Password hashing | `src/auth/password.js` | argon2id from `node:crypto`, PHC strings, constant-time compare. |
| User model | `src/models/User.js` | Users with optional email, optional password hash, list of linked provider identities. |
| Logging / audit | `src/logger.js` | pino JSON logs; `audit()` writes one event per security action and counts it as a metric. |
| Metrics | `src/metrics.js` | prom-client registry, `auth_events_total`, `mongodb_connected`, internal `/metrics` server. |
| MongoDB | docker-compose `mongo` | Users and sessions. Internal network only; app connects as the least-privilege `app` user. |
| Prometheus / Grafana | `monitoring/` | Optional profile: scrapes the app, evaluates two alerts, shows a dashboard. |

## Request pipeline (`src/app.js`, in order)

1. Security headers (every response, including errors).
2. `GET /health`: before logging and sessions, so probes don't flood logs or create sessions.
3. Request logger (allow-listed fields only).
4. Form body parser (10 kB limit).
5. CSRF gate: non-GET requests need `Sec-Fetch-Site: same-origin` or `Origin` = `BASE_URL`.
6. Session (cookie → MongoDB), then Passport restores `req.user`.
7. Static files, `/auth/*`, `/profile`, `/providers`.
8. 404, then the error handler (4xx → `bad_request`, else `internal_error`; details only in logs).

## Local login

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as App
  participant DB as MongoDB
  B->>A: POST /auth/login (email, password) + Origin
  A->>A: CSRF gate, IP limiter (20/15 min)
  A->>A: validate input (2 strings, sizes), account limiter (5/15 min)
  A->>DB: find user by email (+passwordHash)
  A->>A: argon2id verify (dummy hash if no user)
  alt match
    A->>A: regenerate session, store user id, reset account limiter
    A->>DB: save session
    A-->>B: 302 / + Set-Cookie sid (HttpOnly, SameSite=Lax)
  else no match
    A-->>B: 302 /?error=login (audit auth.login.failure)
  end
```

## Google login (OIDC, Authorization Code + PKCE)

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as App
  participant G as Google
  B->>A: GET /auth/google
  A->>A: create state, nonce, PKCE verifier; keep them in the session
  A-->>B: 302 to Google (client_id, redirect_uri, state, nonce, code_challenge S256)
  B->>G: user signs in, consents
  G-->>B: 302 /auth/google/callback?code&state&iss
  B->>A: GET callback
  A->>A: check state (single use), iss
  A->>G: POST token endpoint (code + code_verifier + client secret)
  G-->>A: ID token + access token
  A->>A: verify ID token: signature (JWKS), iss, aud, exp, nonce
  A->>A: resolveOAuthUser(sub, verified email)
  A-->>B: 302 / with a new session
```

GitHub is the same shape with `state` + PKCE but no ID token: the app reads the profile and verified primary email
with the access token, checks `iss` (RFC 9207) itself, and does not store the token.

## Account resolution (`resolveOAuthUser`)

| Situation | Result |
|---|---|
| Logged in, identity not linked anywhere | Link it to the current user (`auth.link`). |
| Logged in, identity linked to someone else | Refuse (`identity_linked_elsewhere`). |
| Not logged in, identity known | Log in as its owner. |
| Not logged in, new identity, email already used | Refuse (`email_in_use`): no auto-linking by email. |
| Not logged in, new identity, new email | Create a user. |

## Data model

```text
users
  _id
  email          optional, lowercase; unique when present; only verified provider emails are stored
  displayName    optional
  passwordHash   optional, select:false ($argon2id$v=19$m=19456,t=2,p=1$salt$hash)
  providers[]    { provider: google|github, providerId: Google sub / GitHub user id }; unique pair
  createdAt, updatedAt

sessions (connect-mongo)
  _id = session id, session = { passport: { user: <user id> }, oauth state/PKCE while a flow runs }, expires (TTL index)
```

## Trust boundaries

```mermaid
flowchart LR
  subgraph Internet
    B[Browser / attacker]
    IdP[Google / GitHub]
  end
  subgraph Host["Host (127.0.0.1 ports only)"]
    subgraph edge["edge network"]
      APP[app :3000 public, :9464 metrics]
      PR[Prometheus :9090]
      GR[Grafana :3001]
    end
    subgraph db["db network (internal: no internet, no host)"]
      M[(MongoDB)]
    end
  end
  B -- "untrusted: body, query, cookies, headers" --> APP
  IdP -- "untrusted until verified: code, state, iss, tokens" --> APP
  APP --> M
  PR -- scrape --> APP
```

1. **Browser → app:** everything is untrusted. Input validation, CSRF gate, rate limits, CSP.
2. **IdP → app:** callback parameters can be forged by anyone; trusted only after state, PKCE, nonce, `iss` and token checks.
3. **App → MongoDB:** least-privilege user, internal network, no published port.
4. **Monitoring:** metrics port only on the Docker network; Prometheus and Grafana bound to loopback.
