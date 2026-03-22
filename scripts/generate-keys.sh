#!/bin/bash
# SecureForge Key Generation Script
# Generates cosign signing key pairs and optional ECDSA keys for package signing
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
KEYS_DIR="${KEYS_DIR:-$REPO_ROOT/keys}"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
info()  { echo -e "${BLUE}[INFO]${NC} $*"; }
ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

info "SecureForge Key Generation"
echo "================================"

mkdir -p "$KEYS_DIR"
chmod 700 "$KEYS_DIR"

# ── cosign key pair (for image signing) ───────────────────────────────────────
info "Generating cosign signing key pair..."
if ! command -v cosign >/dev/null 2>&1; then
    warn "cosign not found — generating RSA key pair with openssl as fallback"

    # Generate ECDSA P-256 key pair using openssl
    openssl ecparam -name prime256v1 -genkey -noout \
        -out "$KEYS_DIR/cosign.key.pem" 2>/dev/null

    openssl ec -in "$KEYS_DIR/cosign.key.pem" \
        -pubout -out "$KEYS_DIR/cosign.pub.pem" 2>/dev/null

    # Create cosign-compatible key format placeholder
    cat > "$KEYS_DIR/cosign.key" <<'EOF'
-----BEGIN ENCRYPTED COSIGN PRIVATE KEY-----
# NOTE: This is a placeholder. Install cosign and run:
#   cosign generate-key-pair --output-key-prefix keys/cosign
# For keyless signing (recommended), use --keyless flag.
-----END ENCRYPTED COSIGN PRIVATE KEY-----
EOF

    info "Generated ECDSA key pair at $KEYS_DIR/"
    info "  Private: $KEYS_DIR/cosign.key.pem (for package signing)"
    info "  Public:  $KEYS_DIR/cosign.pub.pem"
    warn "Install cosign for full image signing support"
else
    if [ -f "$KEYS_DIR/cosign.key" ]; then
        warn "Cosign key already exists at $KEYS_DIR/cosign.key"
        read -r -p "  Overwrite? [y/N] " overwrite
        if [[ ! "$overwrite" =~ ^[Yy]$ ]]; then
            info "Keeping existing keys"
        else
            cd "$KEYS_DIR" && COSIGN_PASSWORD="" cosign generate-key-pair --output-key-prefix cosign
            ok "cosign key pair regenerated"
        fi
    else
        cd "$KEYS_DIR" && COSIGN_PASSWORD="" cosign generate-key-pair --output-key-prefix cosign
        ok "cosign key pair generated at $KEYS_DIR/cosign.{key,pub}"
    fi
fi

# ── Package signing key (RSA for APK signing) ─────────────────────────────────
info "Generating package signing key pair (RSA 4096)..."
if [ -f "$KEYS_DIR/package-signing.key" ]; then
    warn "Package signing key already exists — skipping"
else
    openssl genrsa -out "$KEYS_DIR/package-signing.key" 4096 2>/dev/null
    openssl rsa -in "$KEYS_DIR/package-signing.key" \
        -pubout -out "$KEYS_DIR/package-signing.pub" 2>/dev/null
    ok "Package signing keys generated"
fi

# ── Set secure permissions ────────────────────────────────────────────────────
info "Setting secure file permissions..."
find "$KEYS_DIR" -name "*.key" -exec chmod 600 {} \;
find "$KEYS_DIR" -name "*.pem" -exec chmod 600 {} \;
find "$KEYS_DIR" -name "*.pub" -exec chmod 644 {} \;
ok "Permissions set"

# ── Generate key metadata file ────────────────────────────────────────────────
cat > "$KEYS_DIR/README.md" <<EOF
# SecureForge Signing Keys

Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)

## Files

| File | Purpose | Access |
|---|---|---|
| cosign.key | Image signing private key (cosign) | Private — never commit |
| cosign.pub | Image signing public key (cosign) | Public — share with verifiers |
| package-signing.key | Package signing private key | Private — never commit |
| package-signing.pub | Package signing public key | Public |

## Key Rotation

Keys should be rotated:
- cosign.key: Annually
- package-signing.key: Quarterly

To rotate, run: ./scripts/generate-keys.sh

## Keyless Signing (Recommended for CI/CD)

For GitHub Actions and other OIDC-capable CI systems, use keyless signing:
  forge-sign.py sign --image <ref> --keyless

This uses OIDC tokens from the CI provider and Sigstore's Fulcio CA.
No key management required.

## Usage

Sign an image:
  forge-sign.py sign --image registry/app:tag --key keys/cosign.key

Verify a signature:
  forge-sign.py verify --image registry/app:tag --key keys/cosign.pub
EOF

echo ""
ok "Keys generated in $KEYS_DIR/"
echo ""
echo "Files:"
ls -la "$KEYS_DIR/"
echo ""
warn "SECURITY REMINDER: Never commit private key files to git!"
echo "  The .gitignore should exclude keys/*.key and keys/*.pem"
echo ""

# Add to .gitignore if present
GITIGNORE="$REPO_ROOT/.gitignore"
if [ -f "$GITIGNORE" ] && ! grep -q "keys/\*.key" "$GITIGNORE" 2>/dev/null; then
    echo "" >> "$GITIGNORE"
    echo "# SecureForge signing keys — never commit private keys" >> "$GITIGNORE"
    echo "keys/*.key" >> "$GITIGNORE"
    echo "keys/*.pem" >> "$GITIGNORE"
    ok ".gitignore updated to exclude private keys"
fi
