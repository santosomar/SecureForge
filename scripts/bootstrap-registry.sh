#!/bin/bash
# SecureForge Registry Bootstrap Script
# Sets up an OCI registry (using CNCF Distribution registry) for local development
# For production, use Harbor, Nexus, ECR, or Artifactory.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
info()  { echo -e "${BLUE}[INFO]${NC} $*"; }
ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

REGISTRY_HOST="${1:-localhost}"
REGISTRY_PORT="${2:-5000}"
REGISTRY_DATA_DIR="${REGISTRY_DATA_DIR:-$REPO_ROOT/.registry-data}"

info "SecureForge Registry Bootstrap"
info "Registry: ${REGISTRY_HOST}:${REGISTRY_PORT}"
echo "================================"

# ── Validate Docker is available ──────────────────────────────────────────────
command -v docker >/dev/null 2>&1 || error "Docker is required"

# ── Create registry data directory ────────────────────────────────────────────
mkdir -p "$REGISTRY_DATA_DIR"/{data,auth,certs,config}

# ── Generate TLS certificate for registry ────────────────────────────────────
CERT_DIR="$REGISTRY_DATA_DIR/certs"
if [ ! -f "$CERT_DIR/registry.crt" ]; then
    info "Generating self-signed TLS certificate for registry..."
    openssl req -newkey rsa:4096 -nodes -sha256 \
        -keyout "$CERT_DIR/registry.key" \
        -x509 -days 365 \
        -out "$CERT_DIR/registry.crt" \
        -subj "/CN=${REGISTRY_HOST}" \
        -addext "subjectAltName=DNS:${REGISTRY_HOST},DNS:localhost,IP:127.0.0.1" \
        2>/dev/null
    ok "TLS certificate generated"
fi

# ── Generate registry htpasswd credentials ────────────────────────────────────
AUTH_FILE="$REGISTRY_DATA_DIR/auth/htpasswd"
if [ ! -f "$AUTH_FILE" ]; then
    info "Generating registry credentials..."
    REGISTRY_USER="${REGISTRY_USER:-secureforge}"
    REGISTRY_PASS="${REGISTRY_PASS:-$(openssl rand -base64 24)}"

    if command -v htpasswd >/dev/null 2>&1; then
        htpasswd -Bbn "$REGISTRY_USER" "$REGISTRY_PASS" > "$AUTH_FILE"
    else
        # Use docker as fallback
        docker run --rm \
            --entrypoint htpasswd \
            httpd:2 -Bbn "$REGISTRY_USER" "$REGISTRY_PASS" > "$AUTH_FILE"
    fi

    # Save credentials
    cat > "$REGISTRY_DATA_DIR/credentials.txt" <<EOF
Registry: ${REGISTRY_HOST}:${REGISTRY_PORT}
Username: ${REGISTRY_USER}
Password: ${REGISTRY_PASS}
EOF
    chmod 600 "$REGISTRY_DATA_DIR/credentials.txt"
    ok "Credentials saved to $REGISTRY_DATA_DIR/credentials.txt"
    warn "SAVE THESE CREDENTIALS: $REGISTRY_USER / $REGISTRY_PASS"
fi

# ── Create registry config ────────────────────────────────────────────────────
cat > "$REGISTRY_DATA_DIR/config/config.yml" <<EOF
version: 0.1
log:
  level: warn
  formatter: json

storage:
  filesystem:
    rootdirectory: /var/lib/registry
  delete:
    enabled: true
  maintenance:
    uploadpurging:
      enabled: true
      age: 168h
      interval: 24h

http:
  addr: :5000
  headers:
    X-Content-Type-Options: [nosniff]
    X-Frame-Options: [DENY]
    Strict-Transport-Security: ["max-age=31536000; includeSubDomains"]
  tls:
    certificate: /certs/registry.crt
    key: /certs/registry.key

auth:
  htpasswd:
    realm: SecureForge Registry
    path: /auth/htpasswd

validation:
  manifests:
    urls:
      allow:
        - ^https?://
EOF

# ── Start registry container ──────────────────────────────────────────────────
CONTAINER_NAME="secureforge-registry"

if docker ps -q -f "name=${CONTAINER_NAME}" | grep -q .; then
    warn "Registry container '${CONTAINER_NAME}' is already running"
    REGISTRY_RUNNING=true
else
    info "Starting registry container..."
    docker run -d \
        --name "${CONTAINER_NAME}" \
        --restart unless-stopped \
        -p "${REGISTRY_PORT}:5000" \
        -v "$REGISTRY_DATA_DIR/data:/var/lib/registry" \
        -v "$REGISTRY_DATA_DIR/auth:/auth:ro" \
        -v "$REGISTRY_DATA_DIR/certs:/certs:ro" \
        -v "$REGISTRY_DATA_DIR/config/config.yml:/etc/docker/registry/config.yml:ro" \
        registry:2 >/dev/null

    # Wait for registry to be ready
    info "Waiting for registry to be ready..."
    for i in $(seq 1 20); do
        if curl -sf -k "https://${REGISTRY_HOST}:${REGISTRY_PORT}/v2/" >/dev/null 2>&1; then
            ok "Registry is ready"
            break
        fi
        sleep 1
        echo -n "."
    done
    echo ""
fi

# ── Configure Docker to trust the registry certificate ───────────────────────
info "Configuring Docker to trust registry certificate..."
DOCKER_CERT_DIR="/etc/docker/certs.d/${REGISTRY_HOST}:${REGISTRY_PORT}"
sudo mkdir -p "$DOCKER_CERT_DIR" 2>/dev/null || mkdir -p "$HOME/.docker/certs.d/${REGISTRY_HOST}:${REGISTRY_PORT}" 2>/dev/null || true
sudo cp "$CERT_DIR/registry.crt" "$DOCKER_CERT_DIR/ca.crt" 2>/dev/null || \
    cp "$CERT_DIR/registry.crt" "$HOME/.docker/certs.d/${REGISTRY_HOST}:${REGISTRY_PORT}/ca.crt" 2>/dev/null || true

# ── Create SecureForge namespace structure ────────────────────────────────────
info "Registry namespaces to be created on first push:"
echo "  ${REGISTRY_HOST}:${REGISTRY_PORT}/secureforge/base/"
echo "  ${REGISTRY_HOST}:${REGISTRY_PORT}/secureforge/"
echo "  ${REGISTRY_HOST}:${REGISTRY_PORT}/secureforge/dev/"

# ── Log in to registry ────────────────────────────────────────────────────────
CREDS="$REGISTRY_DATA_DIR/credentials.txt"
if [ -f "$CREDS" ]; then
    REGISTRY_USER=$(grep "Username:" "$CREDS" | awk '{print $2}')
    REGISTRY_PASS=$(grep "Password:" "$CREDS" | awk '{print $2}')
    echo "$REGISTRY_PASS" | docker login \
        "https://${REGISTRY_HOST}:${REGISTRY_PORT}" \
        --username "$REGISTRY_USER" \
        --password-stdin 2>/dev/null && ok "Logged in to registry"
fi

echo ""
ok "Registry bootstrap complete!"
echo ""
echo "Registry URL:  https://${REGISTRY_HOST}:${REGISTRY_PORT}"
echo "Credentials:   $REGISTRY_DATA_DIR/credentials.txt"
echo "TLS Cert:      $CERT_DIR/registry.crt"
echo ""
echo "Set in your .env:"
echo "  REGISTRY=${REGISTRY_HOST}:${REGISTRY_PORT}"
echo "  REGISTRY_PREFIX=${REGISTRY_HOST}:${REGISTRY_PORT}/secureforge"
echo ""
echo "To stop the registry:"
echo "  docker stop secureforge-registry"
