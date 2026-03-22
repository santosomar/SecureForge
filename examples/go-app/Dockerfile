# SecureForge Example — Go API Application
# Pure Go with no CGO: compiles to a static binary, runs on secureforge/static

# ── Stage 1: Build ────────────────────────────────────────────────────────────
FROM golang:1.22-alpine AS builder

WORKDIR /build

# Download dependencies
COPY go.mod ./
RUN go mod download

# Build statically linked binary (no CGO, no external dependencies)
COPY main.go ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build \
    -ldflags="-w -s -extldflags '-static'" \
    -trimpath \
    -o /build/server \
    ./main.go

# Verify the binary is static
RUN file /build/server | grep -q "statically linked" || \
    (echo "Binary is NOT static — build failed" && exit 1)

# ── Stage 2: Final distroless image ──────────────────────────────────────────
# Use SecureForge static base (scratch + ca-certs + tzdata + nonroot user)
FROM registry.internal/secureforge/base/static:latest

# Copy the static binary
COPY --from=builder --chown=65532:65532 /build/server /server

# No shell, no package manager, no tools — distroless
USER 65532

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/server", "--healthcheck"]

ENTRYPOINT ["/server"]
