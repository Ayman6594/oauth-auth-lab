---
name: project-docs
description: Write or update README.md and docs/ for this repo from the real code. Use when asked to document the project, write the README, architecture or runbook docs.
---

# Project docs

## Rules
1. **Read the real code first**: `package.json`, `src/`, `tests/`, `Dockerfile`, `docker-compose*.yml`, `.github/workflows/`, `.env.example`. Document what exists, not what was planned.
2. **Never invent** features, metrics, badges, coverage numbers or benchmarks. If something is planned but not built, put it under "Not yet implemented" or leave it out.
3. Plain, direct English. No marketing words ("blazing", "robust", "seamless", "enterprise-grade").
4. **Verify every command and path** before finishing: run each quick-start command, or say clearly that it was not run. Check that every file path in the docs exists.

## README.md order
1. Title + one-paragraph summary
2. Why it exists (the problem, and what you learn from it)
3. Architecture: Mermaid diagram (browser → Express → Passport strategies → IdPs; sessions → MongoDB)
4. Stack, with one line on why each part was chosen
5. Features: only the implemented ones
6. Quick start: verified commands from a fresh clone (`.env` setup, `docker compose up`, `npm test`)
7. Security decisions: what was done and why (hashing, sessions, CSRF, state/PKCE, headers, rate limits, logging)
8. CI/CD: each job and what it catches
9. Annotated project tree (one comment per important file/dir)
10. Troubleshooting: real errors seen in this project and their fixes
11. What I learned

## Other docs
- `docs/architecture.md`: components, request/auth flows (Mermaid sequence diagrams), data model, trust boundaries.
- `docs/runbook.md`: start/stop, env vars, health checks, logs to look at, common incidents and their fixes, secret rotation.

## Finish
List any command you could not verify, and why.
