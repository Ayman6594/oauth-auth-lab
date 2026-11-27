# oauth-auth-lab: rules for Claude

Learning project: secure auth (OAuth 2.0 / OIDC via Google + GitHub, plus local email/password).
Stack: Node.js LTS, Express, Passport.js, MongoDB, express-session + connect-mongo.
The owner is learning Security / Cloud / DevOps. Teach while building.

## Hard rules
- **Free only.** Free tools and free tiers only. Warn before anything that needs a credit card.
- **No secrets in git.** Secrets live in `.env` (gitignored). Document every variable in `.env.example` with an empty or placeholder value.
- **One phase at a time.** Finish the phase, then give a summary, a verification checklist, 1 enterprise connection and 1 interview question, and wait for "next".
- **Explain why before code.** Explain the reason for each step before writing it.
- **Security first.** Use secure defaults (hashing, cookie flags, CSRF, rate limits, validation). Never weaken security to make something work.
- **Verify before claiming.** Run tests/commands before saying "done". If something failed or is unfinished, say so.
- **Ask first.** Ask before installing system software or running anything destructive (`sudo`, `rm -rf`, force-push, history rewrites).
- **Own systems only.** Attack/scan only this app on localhost (or its own deployment).
- **Git.** Conventional commits (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`). Commit after each phase. Don't push until told to.

## Roadmap
Done: Phase 0 (bootstrap), 1 (OAuth/OIDC concepts), 2 (app), 3 (hardening), 4 (attacks, `docs/security-testing.md`), 5 (tests), 6 (containers, `docs/container-security.md`), 7 (CI/CD, `docs/ci-cd.md`), 9 (monitoring, `docs/monitoring.md`), 10 (README, `docs/architecture.md`, `docs/runbook.md`, `docs/threat-model.md`, final review). Skipped: 8 (deploy prepared, not deployed: every free host with a permanent URL wanted a card, `docs/deploy.md`).

- **Phase 5 - Tests:** Jest + Supertest for auth flows and security checks. Run them for real and show results.
- **Phase 6 - Containers:** multi-stage Dockerfile, non-root user, healthcheck, docker-compose (app + MongoDB). Scan the image with Trivy.
- **Phase 7 - CI/CD (GitHub Actions, free):** jobs lint, tests, npm audit, Gitleaks (secrets), Trivy (image), CodeQL; Dependabot config. Explain what each job catches. CodeQL on a private repo needs paid GitHub Advanced Security: ask before that job whether to make the repo public.
- **Phase 8 - Free deploy (skipped by the owner's choice):** Render or Railway (or Azure/AWS free tier) + MongoDB Atlas M0, HTTPS, env vars set in the platform. Explain cost risks and budget alerts. Warn before anything that needs a credit card. Update OAuth redirect URIs for production (new production secrets, separate from dev).
- **Phase 9 - Monitoring:** /health endpoint, structured logs, optional Prometheus metrics + Grafana in docker-compose (local, free). Show 2 useful alerts (e.g. many failed logins).
- **Phase 10 - Docs and review:** project-docs skill → README.md (+ docs/architecture.md, docs/runbook.md); threat-model skill → docs/threat-model.md. Then a final review of the whole repo: bugs, security holes, leftover secrets, unnecessary code. Fix what you can, list what remains.

**Definition of done:** tests pass, CI green, no secrets in git history, image scan clean or documented, README quick start works from a fresh clone, threat model written, deploy-ready (`render.yaml` + `docs/deploy.md`; live deploy skipped).

After each phase: summary, verification checklist, 1 enterprise connection, 1 interview question, then wait for "next".

## Layout
- `src/` app code
- `tests/` Jest + Supertest
- `docs/` architecture, runbook, threat model
- `.claude/skills/` project skills: `project-docs`, `threat-model`
