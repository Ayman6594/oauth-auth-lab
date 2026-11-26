---
name: threat-model
description: Produce docs/threat-model.md, a STRIDE threat model and OAuth-specific security review of this repo based on the real code. Use when asked to threat-model, security-review or assess the attack surface of the app.
---

# Threat model

Read the code before writing anything. Every finding must cite a file (`src/...:line`) or say "not found in code".
Mark each finding **confirmed** (verified in code or by a test/request), **suspected** (likely, not verified) or **N/A**.

## Output: docs/threat-model.md
1. **Scope and assets**: what is in and out of scope. Assets: user credentials, password hashes, session cookies, OAuth client secrets, provider tokens, user PII, audit logs.
2. **Trust boundaries**: Mermaid data-flow diagram (browser, app, MongoDB, Google, GitHub, hosting platform, CI). Mark each boundary.
3. **Attack surface**: every route (method, path, auth required?), every input, cookies, env vars, exposed ports, third-party dependencies.
4. **STRIDE table**, columns: Category | Threat | How it applies here | Likelihood (L/M/H) | Impact (L/M/H) | Mitigation (file ref) | Gap | Status
5. **OAuth / auth checks**, one row each, with status and evidence:
   - `state` generated, bound to session, verified on callback
   - `nonce` (OIDC/Google) sent and checked in the ID token
   - PKCE (S256) used where the provider supports it
   - Exact redirect URI matching (app and provider console)
   - Token storage: where access/refresh tokens are kept; are they needed at all?
   - Session fixation: session ID regenerated on login
   - CSRF on state-changing routes (login, register, logout, account linking)
   - Open redirect: `returnTo`/`next` parameters restricted to relative paths
   - Account-linking takeover: no auto-linking on unverified email
   - Brute force / credential stuffing: rate limits, lockout, generic errors
   - Password hashing: algorithm and parameters (argon2id / bcrypt cost)
   - Logout / revocation: session destroyed server-side, cookie cleared
6. **Detection**: for each main threat, which log event or field shows it (pino audit events, rate-limit hits, failed logins by IP).
7. **Hardening backlog**: ranked by risk (likelihood × impact) then effort.
8. **Residual risk**: what is accepted and why.
9. **OWASP Top 10 (2021) mapping**: map each finding to A01–A10.

Plain English. No invented findings. If you could not check something, say so.
