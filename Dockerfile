# syntax=docker/dockerfile:1

# ---- Stage 1: production dependencies only (jest, supertest... never reach the final image)
FROM node:26.13.1-alpine@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
# --ignore-scripts: no package install scripts run (supply-chain defense); none of our prod deps need one.
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

# ---- Stage 2: runtime
FROM node:26.13.1-alpine@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5
ENV NODE_ENV=production
# Trivy findings (docs/container-security.md):
# - apk upgrade: OS packages (OpenSSL, zlib) fixed by Alpine after the base image was published.
# - remove npm/npx: never used at runtime (CMD is plain node), and its bundled deps carried all HIGH CVEs.
RUN apk upgrade --no-cache && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx
WORKDIR /app
# Files stay owned by root and are read-only for the app user: a compromised process can't rewrite its own code.
COPY --from=deps /app/node_modules ./node_modules
COPY package.json ./
COPY src ./src
COPY public ./public

# Built-in unprivileged user (uid 1000) from the official image.
USER node
EXPOSE 3000

# No curl/wget needed: Node's own fetch. Unhealthy = DB down or process stuck. Same PORT as the app (Render sets 10000).
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch(`http://127.0.0.1:${process.env.PORT || 3000}/health`).then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]

# node directly, not `npm start`: npm doesn't forward SIGTERM, which would break graceful shutdown.
CMD ["node", "src/server.js"]
