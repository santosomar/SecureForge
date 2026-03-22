# SecureForge Example — Python Flask Application
# Multi-stage build: build stage installs deps, final stage is distroless

# ── Stage 1: Dependency installation ─────────────────────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /build

# Install build dependencies only
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install into a prefix
COPY requirements.txt .
RUN pip install --user --no-cache-dir -r requirements.txt

# ── Stage 2: Final distroless image ──────────────────────────────────────────
# Use the SecureForge Python 3.12 distroless base
FROM registry.internal/secureforge/python3:3.12.3

# Copy installed Python packages from builder
COPY --from=builder /root/.local /home/nonroot/.local

# Copy application source
COPY --chown=65532:65532 app.py /app/app.py

# Set PATH to include user-installed packages
ENV PATH="/home/nonroot/.local/bin:$PATH"
ENV PYTHONPATH="/app"
ENV FLASK_ENV="production"
ENV PORT="8080"

# Run as nonroot user (already set in base image)
USER 65532

# Expose app port
EXPOSE 8080

# Health check (without shell — use exec form)
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/bin/python3", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8080/healthz')"]

ENTRYPOINT ["/usr/bin/python3", "/app/app.py"]
