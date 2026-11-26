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

## Layout
- `src/` app code
- `tests/` Jest + Supertest
- `docs/` architecture, runbook, threat model
- `.claude/skills/` project skills: `project-docs`, `threat-model`
