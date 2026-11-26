# OAuth 2.0 / OIDC: reference notes

## OAuth 2.0 vs OpenID Connect
| | OAuth 2.0 (RFC 6749) | OpenID Connect (OIDC) |
|---|---|---|
| Purpose | **Authorization**: let an app call an API on the user's behalf | **Authentication**: tell the app *who* the user is |
| Main artifact | Access token (for the API) | ID token (JWT, for the app) |
| Trigger | any `scope` | `scope` contains `openid` |
| In this project | GitHub (OAuth 2.0 only: identity comes from calling `GET https://api.github.com/user`) | Google (full OIDC: ID token + discovery + JWKS) |

## Roles (mapped to this project)
| Role | Here |
|---|---|
| Resource owner | The user |
| Client | Our Express app (confidential client: has a `client_secret`, kept server-side) |
| Authorization server / OpenID Provider | Google `accounts.google.com`, GitHub `github.com/login/oauth` |
| Resource server | Google APIs, `api.github.com` |

## Authorization Code + PKCE (Google, OIDC)
```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as Our app (Express)
    participant G as Google (OpenID Provider)
    B->>A: GET /auth/google
    A->>A: create state, nonce, code_verifier (store in session)<br/>code_challenge = BASE64URL(SHA256(code_verifier))
    A-->>B: 302 → Google /authorize?response_type=code&client_id&redirect_uri<br/>&scope=openid email profile&state&nonce&code_challenge&code_challenge_method=S256
    Note over B,G: Front channel (through the browser, visible in DevTools)
    B->>G: GET /authorize?...
    G-->>B: login + consent (+ MFA)
    B->>G: user signs in
    G-->>B: 302 → redirect_uri?code=...&state=...
    B->>A: GET /auth/google/callback?code&state
    A->>A: state == session.state ? else reject
    Note over A,G: Back channel (server to server, NOT visible in browser DevTools)
    A->>G: POST /token (code, code_verifier, client_id, client_secret, redirect_uri)
    G->>G: SHA256(code_verifier) == code_challenge? code unused? redirect_uri matches?
    G-->>A: access_token, id_token (JWT), [refresh_token]
    A->>A: validate id_token: signature (JWKS), iss, aud, exp, nonce
    A->>A: find/create user by (provider="google", sub)<br/>regenerate session ID
    A-->>B: 302 → /profile, Set-Cookie: sid (HttpOnly; Secure; SameSite=Lax)
```

## Protection parameters
| Parameter | Created by / stored in | Protects against | Checked by |
|---|---|---|---|
| `state` | App, random, stored in session | CSRF on the callback ("login CSRF": victim gets logged into the attacker's account) | App on callback |
| `code_verifier` / `code_challenge` (PKCE, S256) | App; verifier stays server-side | Stolen authorization code being redeemed by someone else | Authorization server at `/token` |
| `nonce` | App, random, stored in session | ID token replay / injection | App, inside the ID token |
| Exact `redirect_uri` | Registered in provider console | Code sent to an attacker's URL | Authorization server |

## Tokens
| Token | Format | Audience | Lifetime | Use it for | Never |
|---|---|---|---|---|---|
| Access token | Opaque or JWT | Resource server (API) | Short (min–1 h) | Calling the API | Use as proof of login in your app |
| Refresh token | Opaque | Authorization server | Long (days–months) | Getting new access tokens | Send to the browser; store unencrypted |
| ID token | JWT (signed) | **Your app** (`aud` = your client_id) | Short | Knowing who logged in (`iss` + `sub`) | Send to APIs as a bearer token |
| Our session cookie | Random ID | Our app | Our choice | Our own login state | Put tokens inside it |

Key identity rule: identify a user by **(issuer, sub)**, never by email alone. Only trust email if `email_verified` is true.

## Deprecated flows
- **Implicit** (`response_type=token`): token in the URL fragment → leaks via history and Referer. Replaced by Code + PKCE.
- **Resource Owner Password Credentials**: the app sees the user's password. Defeats the point of OAuth; no MFA.
