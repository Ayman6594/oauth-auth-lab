# CI/CD (Phase 7)

`.github/workflows/ci.yml` runs on every push to `main`, every pull request, and on demand. Free: private repos get
2,000 Actions minutes/month; an account with no payment method on file can't be charged (jobs just stop at the quota).

## Jobs and what they catch

| Job | Runs | Catches | Fails when |
| --- | --- | --- | --- |
| `lint` | ESLint (recommended rules) | Bugs before tests: undefined/unused variables, unreachable code | any error |
| `test` | Jest + Supertest, MongoDB service container | Regressions in auth and security behavior (38 tests) | any test fails |
| `audit` | `npm audit` on the lockfile | Known CVEs in dependencies | a **production** dependency has a moderate+ CVE (dev-only findings are printed, not blocking) |
| `secrets` | Gitleaks over the **whole git history** | API keys, tokens, passwords ever committed (deleting them in a later commit doesn't un-leak them) | any finding |
| `image` | Docker build + Trivy (image and Dockerfile) | OS/library CVEs in the shipped image, secrets in layers, Dockerfile misconfigurations | a HIGH/CRITICAL CVE **with a fix available**, or a Dockerfile misconfiguration |
| `codeql` | GitHub CodeQL (SAST) | Code-level flaws: injection, unsafe redirects, prototype pollution... | (results go to the Security tab) |

`codeql` is **skipped while the repo is private**: code scanning on private repos needs paid GitHub Advanced Security.
It turns on by itself if the repo is ever made public.

## Hardening of the pipeline itself

- **Least-privilege token**: `permissions: contents: read` by default; only `codeql` gets `security-events: write`.
- **`persist-credentials: false`** on checkout: the token isn't left in `.git/config` for later steps.
- **Actions pinned to full commit SHAs** (tag in a comment). Tags are movable: in March 2026 attackers re-pointed
  `aquasecurity/trivy-action` tags to code that stole CI secrets. Scanners run as **digest-pinned** Docker images instead of marketplace actions.
- **No Docker socket mount** for Trivy: the image is exported with `docker save` and scanned as a file.
- **Base images pinned by digest** (`Dockerfile`, `docker-compose.yml`, CI service): a re-pushed tag can't change what we build on.
- **`npm ci --ignore-scripts`**: no package install scripts run in CI.

## Dependabot (`.github/dependabot.yml`)

Weekly PRs for npm, GitHub Actions SHAs, the Dockerfile base image and the compose MongoDB image. Every PR goes through CI.
`cooldown: 7 days`: only versions public for a week are proposed, which skips most malicious releases (usually pulled within days).
Dev dependencies are grouped into one PR.

## Gate choices (and why)

- **Trivy `--ignore-unfixed`**: a CVE with no fixed version can't be fixed by us; failing the build on it would just teach everyone to ignore red CI. Those are still printed in the report step and reviewed.
- **`npm audit` gates production deps only**: the 18 moderate dev-only findings (`glob`/`minimatch` via Jest) never ship. They show in the log and Dependabot proposes updates.

## Run the same checks locally

```bash
npm run lint
npm test
npm audit --omit=dev --audit-level=moderate
docker run --rm -v "$PWD:/repo" -w /repo zricethezav/gitleaks:v8.30.1 git . --redact
docker run --rm -v "$PWD:/repo" -w /repo rhysd/actionlint:1.7.7
```
