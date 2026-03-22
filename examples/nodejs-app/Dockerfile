# SecureForge Example — Node.js Express Application
# Multi-stage: npm install in builder, node_modules + app copied to distroless

# ── Stage 1: Dependency installation ─────────────────────────────────────────
FROM node:20-alpine AS builder

WORKDIR /build

# Copy package files
COPY package.json package-lock.json* ./

# Install production dependencies only (no devDependencies)
RUN npm ci --omit=dev --no-audit && \
    npm cache clean --force

# ── Stage 2: Final distroless image ──────────────────────────────────────────
FROM registry.internal/secureforge/nodejs:20.12.2

# Copy production node_modules
COPY --from=builder --chown=65532:65532 /build/node_modules /app/node_modules

# Copy application code
COPY --chown=65532:65532 app.js /app/app.js
COPY --chown=65532:65532 package.json /app/package.json

WORKDIR /app

# Production environment settings
ENV NODE_ENV=production \
    PORT=8080

USER 65532

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/bin/node", "-e", "require('http').get('http://localhost:8080/healthz', (r) => process.exit(r.statusCode === 200 ? 0 : 1)).on('error', () => process.exit(1))"]

ENTRYPOINT ["/usr/bin/node", "/app/app.js"]
