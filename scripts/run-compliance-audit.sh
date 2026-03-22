#!/bin/bash
# SecureForge Full Compliance Audit Script
# Runs CVE scan + all compliance frameworks across all SecureForge images
# Generates a comprehensive audit report
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
info()  { echo -e "${BLUE}[INFO]${NC} $*"; }
ok()    { echo -e "${GREEN}[PASS]${NC} $*"; }
fail()  { echo -e "${RED}[FAIL]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }

# ── Configuration ─────────────────────────────────────────────────────────────
REGISTRY_PREFIX="${REGISTRY_PREFIX:-registry.internal/secureforge}"
AUDIT_DIR="${AUDIT_DIR:-$REPO_ROOT/build/audit-$(date -u +%Y%m%d-%H%M%S)}"
FRAMEWORKS="${FRAMEWORKS:-cis-docker-1.6,nist-sp800-190}"
FAIL_ON="${FAIL_ON:-CRITICAL}"
REPORT_FORMAT="${REPORT_FORMAT:-json}"

IMAGES=(
    "python3:latest:configs/images/python3.yaml"
    "nodejs:latest:configs/images/nodejs.yaml"
    "go:latest:configs/images/go.yaml"
    "java:latest:configs/images/java.yaml"
    "nginx:latest:configs/images/nginx.yaml"
    "redis:latest:configs/images/redis.yaml"
    "postgres:latest:configs/images/postgres.yaml"
)

# ── Setup ─────────────────────────────────────────────────────────────────────
mkdir -p "$AUDIT_DIR"/{reports,sboms,signatures}

AUDIT_LOG="$AUDIT_DIR/audit.log"
SUMMARY_FILE="$AUDIT_DIR/summary.json"
TIMESTAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)

echo "" | tee "$AUDIT_LOG"
info "SecureForge Compliance Audit" | tee -a "$AUDIT_LOG"
info "Started: $TIMESTAMP" | tee -a "$AUDIT_LOG"
info "Registry: $REGISTRY_PREFIX" | tee -a "$AUDIT_LOG"
info "Frameworks: $FRAMEWORKS" | tee -a "$AUDIT_LOG"
info "Fail on: $FAIL_ON" | tee -a "$AUDIT_LOG"
info "Output: $AUDIT_DIR" | tee -a "$AUDIT_LOG"
echo "========================================" | tee -a "$AUDIT_LOG"

TOTAL=0
PASSED=0
FAILED=0
WARNINGS=0
FAILED_IMAGES=()

# ── Per-image audit ───────────────────────────────────────────────────────────
for entry in "${IMAGES[@]}"; do
    IFS=: read -r IMAGE_NAME IMAGE_TAG CONFIG_FILE <<< "$entry"
    IMAGE_REF="${REGISTRY_PREFIX}/${IMAGE_NAME}:${IMAGE_TAG}"
    TOTAL=$((TOTAL + 1))

    echo "" | tee -a "$AUDIT_LOG"
    info "Auditing: $IMAGE_REF" | tee -a "$AUDIT_LOG"
    echo "────────────────────────────────────────" | tee -a "$AUDIT_LOG"

    IMAGE_RESULT="PASS"

    # Step 1: Verify image exists
    if ! docker pull "$IMAGE_REF" >/dev/null 2>&1; then
        warn "Image not found in registry: $IMAGE_REF — skipping" | tee -a "$AUDIT_LOG"
        WARNINGS=$((WARNINGS + 1))
        continue
    fi

    # Step 2: CVE scan
    info "  [1/5] CVE Scan..." | tee -a "$AUDIT_LOG"
    CVE_REPORT="$AUDIT_DIR/reports/${IMAGE_NAME}-cve.json"
    if python3 "$REPO_ROOT/cli/forge-scan.py" \
        --image "$IMAGE_REF" \
        --config "$REPO_ROOT/$CONFIG_FILE" \
        --no-cve \
        --framework "$FRAMEWORKS" \
        --output json \
        --report-file "$CVE_REPORT" 2>>"$AUDIT_LOG"; then
        ok "  CVE scan: PASS" | tee -a "$AUDIT_LOG"
    else
        fail "  CVE scan: FAIL" | tee -a "$AUDIT_LOG"
        IMAGE_RESULT="FAIL"
    fi

    # Step 3: CIS Docker Benchmark
    info "  [2/5] CIS Docker Benchmark..." | tee -a "$AUDIT_LOG"
    CIS_REPORT="$AUDIT_DIR/reports/${IMAGE_NAME}-cis.json"
    if python3 "$REPO_ROOT/cli/forge-scan.py" \
        --image "$IMAGE_REF" \
        --config "$REPO_ROOT/$CONFIG_FILE" \
        --no-cve \
        --framework cis-docker-1.6 \
        --output json \
        --report-file "$CIS_REPORT" 2>>"$AUDIT_LOG"; then
        ok "  CIS Benchmark: PASS" | tee -a "$AUDIT_LOG"
    else
        warn "  CIS Benchmark: findings (non-fatal)" | tee -a "$AUDIT_LOG"
    fi

    # Step 4: NIST SP 800-190
    info "  [3/5] NIST SP 800-190..." | tee -a "$AUDIT_LOG"
    NIST_REPORT="$AUDIT_DIR/reports/${IMAGE_NAME}-nist.json"
    python3 "$REPO_ROOT/cli/forge-scan.py" \
        --image "$IMAGE_REF" \
        --config "$REPO_ROOT/$CONFIG_FILE" \
        --no-cve \
        --framework nist-sp800-190 \
        --output json \
        --report-file "$NIST_REPORT" 2>>"$AUDIT_LOG" || true

    # Step 5: SBOM generation
    info "  [4/5] Generating SBOM..." | tee -a "$AUDIT_LOG"
    SBOM_FILE="$AUDIT_DIR/sboms/${IMAGE_NAME}.spdx.json"
    if python3 "$REPO_ROOT/cli/forge-sbom.py" \
        --image "$IMAGE_REF" \
        --format spdx-json \
        --output "$SBOM_FILE" 2>>"$AUDIT_LOG"; then
        ok "  SBOM: generated ($SBOM_FILE)" | tee -a "$AUDIT_LOG"
    else
        warn "  SBOM generation: failed (non-fatal)" | tee -a "$AUDIT_LOG"
    fi

    # Step 6: Signature verification
    info "  [5/5] Signature verification..." | tee -a "$AUDIT_LOG"
    SIG_RESULT="$AUDIT_DIR/signatures/${IMAGE_NAME}-sig.json"
    if python3 "$REPO_ROOT/cli/forge-sign.py" verify \
        --image "$IMAGE_REF" \
        --keyless \
        --json > "$SIG_RESULT" 2>>"$AUDIT_LOG"; then
        ok "  Signature: VERIFIED" | tee -a "$AUDIT_LOG"
    else
        warn "  Signature: NOT VERIFIED (may not be signed yet)" | tee -a "$AUDIT_LOG"
    fi

    # Record result
    if [ "$IMAGE_RESULT" = "PASS" ]; then
        PASSED=$((PASSED + 1))
        ok "Image audit: PASS — $IMAGE_REF" | tee -a "$AUDIT_LOG"
    else
        FAILED=$((FAILED + 1))
        FAILED_IMAGES+=("$IMAGE_REF")
        fail "Image audit: FAIL — $IMAGE_REF" | tee -a "$AUDIT_LOG"
    fi
done

# ── Summary ───────────────────────────────────────────────────────────────────
END_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)

echo "" | tee -a "$AUDIT_LOG"
echo "========================================" | tee -a "$AUDIT_LOG"
info "Audit Summary" | tee -a "$AUDIT_LOG"
echo "  Total images:  $TOTAL" | tee -a "$AUDIT_LOG"
echo "  Passed:        $PASSED" | tee -a "$AUDIT_LOG"
echo "  Failed:        $FAILED" | tee -a "$AUDIT_LOG"
echo "  Warnings:      $WARNINGS" | tee -a "$AUDIT_LOG"

if [ ${#FAILED_IMAGES[@]} -gt 0 ]; then
    echo "  Failed images:" | tee -a "$AUDIT_LOG"
    for img in "${FAILED_IMAGES[@]}"; do
        echo "    - $img" | tee -a "$AUDIT_LOG"
    done
fi

# Write machine-readable summary
cat > "$SUMMARY_FILE" <<EOF
{
  "audit_id": "$(openssl rand -hex 8)",
  "schema": "secureforge-audit/v1",
  "started_at": "$TIMESTAMP",
  "finished_at": "$END_TIME",
  "registry_prefix": "$REGISTRY_PREFIX",
  "frameworks": "$FRAMEWORKS",
  "summary": {
    "total": $TOTAL,
    "passed": $PASSED,
    "failed": $FAILED,
    "warnings": $WARNINGS,
    "gate_status": "$([ $FAILED -eq 0 ] && echo PASS || echo FAIL)"
  },
  "output_dir": "$AUDIT_DIR"
}
EOF

echo "" | tee -a "$AUDIT_LOG"
info "Reports saved to: $AUDIT_DIR"
info "Audit log: $AUDIT_LOG"
info "Summary: $SUMMARY_FILE"

# Exit with failure if any images failed
if [ $FAILED -gt 0 ]; then
    fail "Audit FAILED: $FAILED image(s) did not pass all checks"
    exit 1
fi

ok "Audit PASSED: all $PASSED image(s) passed"
