# SecureForge

**Enterprise Secure Container Image Ecosystem**

SecureForge is an in-house supply chain security platform that replicates the architecture of Chainguard's apko/melange/Wolfi stack. It provides a complete toolchain for building, signing, scanning, and distributing minimal, distroless container images with full compliance coverage (CIS, NIST SP 800-190, DISA STIG, FIPS 140-3).

---

## Table of Contents

1. [What SecureForge Is and Why](#what-secureforge-is-and-why)
2. [Architecture Overview](#architecture-overview)
3. [Quick Start](#quick-start)
4. [CLI Tool Reference](#cli-tool-reference)
5. [Image Configuration Reference](#image-configuration-reference)
6. [Compliance Frameworks](#compliance-frameworks)
7. [RBAC Model](#rbac-model)
8. [Pipeline Integration](#pipeline-integration)
9. [Contributing](#contributing)

---

## What SecureForge Is and Why

Modern enterprise environments require container images that are:
- **Minimal** — no shells, no package managers, no debugging tools in production
- **Signed** — cryptographically provable origin via cosign + Sigstore
- **Compliant** — continuously validated against CIS, NIST, STIG, and FIPS frameworks
- **Traceable** — full SBOM in SPDX and CycloneDX, SLSA provenance attestations
- **Auditable** — every build action, signing event, and promotion is logged

SecureForge provides all of this as a self-hosted stack you control completely — no dependency on external SaaS for your supply chain security.

### What SecureForge Replaces / Replicates

| Chainguard Tool | SecureForge Equivalent | Function |
|---|---|---|
| apko | `forge-build.py` | Build distroless images from YAML configs |
| melange | `forge-package.py` | Build APK/DEB packages from YAML pipelines |
| cosign | `forge-sign.py` | Sign images and attach attestations |
| — | `forge-scan.py` | Multi-framework CVE + compliance scanner |
| — | `forge-sbom.py` | SPDX + CycloneDX SBOM generator |
| — | `forge-changelog.py` | Audit changelog generator |
| — | `forge-rbac.py` | RBAC policy manager (OPA-backed) |
| Wolfi OS | configs/base/ | Minimal OS base configurations |

---

## Architecture Overview

```
Developer / CI System
        │
        ▼
  forge-build.py ──── reads ──── configs/images/*.yaml
        │                              │
        │                        configs/base/*.yaml
        │
        ├── Generates Dockerfile + build context
        ├── Calls forge-package.py for custom packages
        │         │
        │         └── Signed APK/DEB packages
        │
        ├── Builds image (docker buildx)
        │
        ├── Calls forge-sbom.py → SPDX + CycloneDX SBOM
        │
        ├── Calls forge-sign.py → cosign signature + attestations
        │         ├── SBOM attestation
        │         └── SLSA provenance attestation
        │
        ├── Calls forge-scan.py → CVE + compliance reports
        │         ├── CIS Docker Benchmark
        │         ├── NIST SP 800-190
        │         ├── DISA STIG
        │         └── FIPS 140-3
        │
        └── Push to OCI Registry (if compliance gate passes)
                  │
                  └── forge-changelog.py → audit changelog
```

For full system architecture diagrams, see [ARCHITECTURE.md](./ARCHITECTURE.md).

---

## Quick Start

### Prerequisites

- Python 3.11+
- Docker with buildx plugin
- cosign (https://docs.sigstore.dev/cosign/installation/)
- trivy or grype (for CVE scanning)
- oras (for OCI artifact push)

### 1. Install SecureForge CLI

```bash
cd secureforge/
pip install -r cli/requirements.txt
```

### 2. Generate Signing Keys

```bash
./scripts/generate-keys.sh
```

### 3. Bootstrap Your Registry

```bash
./scripts/bootstrap-registry.sh registry.example.com
```

### 4. Build Your First Image

```bash
# Dry run to preview what will be built
python cli/forge-build.py build --config configs/images/python3.yaml --dry-run

# Build the Python 3.12 distroless image
python cli/forge-build.py build \
  --config configs/images/python3.yaml \
  --tag registry.example.com/secureforge/python3:3.12.3 \
  --arch x86_64,aarch64

# Build and push with full signing + SBOM
python cli/forge-build.py build \
  --config configs/images/python3.yaml \
  --tag registry.example.com/secureforge/python3:3.12.3 \
  --sign \
  --sbom \
  --push
```

### 5. Scan for CVEs and Compliance

```bash
python cli/forge-scan.py \
  --image registry.example.com/secureforge/python3:3.12.3 \
  --framework cis-docker-1.6,nist-sp800-190 \
  --output json
```

### 6. Generate SBOM

```bash
python cli/forge-sbom.py \
  --image registry.example.com/secureforge/python3:3.12.3 \
  --format spdx-json \
  --output python3-sbom.spdx.json
```

---

## CLI Tool Reference

### forge-build.py

The main image builder. Reads SecureForge YAML configs and produces distroless OCI images.

```
Usage: forge-build.py <subcommand> [options]

Subcommands:
  build      Build an image from a config file
  publish    Push a built image to a registry
  inspect    Inspect an image config or built image

Options:
  --config FILE         Path to SecureForge image config YAML
  --tag TAG             Image tag (registry/repo/name:version)
  --arch ARCH           Comma-separated architectures (x86_64,aarch64)
  --variant VARIANT     Image variant: distroless (default) or dev
  --sign                Sign after build with forge-sign.py
  --sbom                Generate SBOM after build
  --push                Push to registry after build
  --dry-run             Preview actions without executing
  --output-dir DIR      Directory for generated build artifacts
  --builder-version VER SecureForge builder version tag
  --slsa                Generate SLSA provenance
  --verbose             Verbose logging
```

**Examples:**

```bash
# Build with multi-arch support
python cli/forge-build.py build \
  --config configs/images/nodejs.yaml \
  --tag registry.internal/secureforge/node:20 \
  --arch x86_64,aarch64 \
  --sign --sbom --push

# Inspect a config file
python cli/forge-build.py inspect --config configs/images/go.yaml

# Publish an already-built image
python cli/forge-build.py publish \
  --image secureforge/python3:3.12.3 \
  --registry registry.internal \
  --sign
```

---

### forge-package.py

Builds custom APK or DEB packages from pipeline YAML definitions (like melange).

```
Usage: forge-package.py <subcommand> [options]

Subcommands:
  build      Build a package from a pipeline YAML
  sign       Sign a built package
  verify     Verify a package signature
  list       List available package configs

Options:
  --config FILE    Path to package pipeline YAML
  --arch ARCH      Target architecture
  --sign           Sign the package after build
  --key FILE       Path to signing key
  --output DIR     Output directory for packages
  --dry-run        Preview actions without executing
```

---

### forge-sign.py

Signs images and attaches SBOM and SLSA attestations using cosign.

```
Usage: forge-sign.py <subcommand> [options]

Subcommands:
  sign         Sign an image
  verify       Verify an image signature
  attest       Attach an attestation to an image
  verify-attest Verify an attestation

Options:
  --image IMAGE        Image reference to sign/verify
  --key FILE           Path to cosign private key (omit for keyless)
  --keyless            Use keyless signing (OIDC)
  --sbom FILE          SBOM file to attach as attestation
  --provenance FILE    SLSA provenance file to attach
  --rekor-url URL      Rekor transparency log URL
  --fulcio-url URL     Fulcio CA URL (keyless mode)
```

---

### forge-scan.py

Multi-framework CVE and compliance scanner.

```
Usage: forge-scan.py [options]

Options:
  --image IMAGE        Image to scan
  --config FILE        SecureForge image config (for config-level checks)
  --framework LIST     Comma-separated frameworks: cis-docker-1.6,nist-sp800-190,stig,fips-140-3
  --severity LEVEL     Minimum severity: CRITICAL,HIGH,MEDIUM,LOW
  --output FORMAT      Output format: json,table,sarif
  --fail-on LEVEL      Exit non-zero if findings >= this severity
  --remediation        Include remediation recommendations
  --report-file FILE   Write report to file
```

---

### forge-sbom.py

Generates SPDX and CycloneDX SBOMs from images.

```
Usage: forge-sbom.py [options]

Options:
  --image IMAGE        Image to generate SBOM for
  --format FORMAT      Output format: spdx-json,cyclonedx-json,table
  --output FILE        Output file path
  --attach             Attach SBOM to image as OCI attestation
  --include-vulns      Include vulnerability data in SBOM
  --namespace URI      SPDX document namespace URI
```

---

### forge-changelog.py

Generates audit-quality changelogs comparing image versions.

```
Usage: forge-changelog.py [options]

Options:
  --image IMAGE        Image name (without tag)
  --from TAG           Source version/tag
  --to TAG             Target version/tag
  --format FORMAT      Output: markdown,json,html
  --diff               Show package-level diff
  --cve-highlights     Highlight CVE fixes
  --output FILE        Output file path
```

---

### forge-rbac.py

Manages RBAC policies backed by OPA (Open Policy Agent).

```
Usage: forge-rbac.py <subcommand> [options]

Subcommands:
  apply        Apply RBAC policies from YAML
  check        Check if a principal can perform an action
  audit        Show audit log for RBAC events
  list-roles   List all defined roles
  list-policies List all active policies

Options:
  --policy FILE    Path to RBAC policy YAML
  --principal ID   Principal (user/service account) to check
  --action ACTION  Action to check (e.g., image:build)
  --resource ID    Resource to check access for
  --opa-url URL    OPA server URL
```

---

## Image Configuration Reference

All image configs live in `configs/images/` and follow the `ImageConfig` schema:

```yaml
apiVersion: secureforge.io/v1
kind: ImageConfig
metadata:
  name: <image-name>
  version: "<semver>"
  description: "<description>"
  maintainer: "<team-email>"
  labels:
    org.secureforge.variant: "distroless|dev"
    org.secureforge.compliance: "cis,nist,fips"

contents:
  repositories:
    - name: <repo-name>
      url: <repo-url>
      key: <signing-key-url>
  packages:
    - <package-name>

accounts:
  groups:
    - groupname: nonroot
      gid: 65532
  users:
    - username: nonroot
      uid: 65532
      gid: 65532
  run-as: 65532

entrypoint:
  command: /path/to/binary
  shell: false

environment:
  ENV_VAR: value

archs:
  - x86_64
  - aarch64

security:
  no-shell: true
  no-package-manager: true
  read-only-rootfs: true
  drop-capabilities:
    - ALL

compliance:
  frameworks:
    - cis-docker-1.6
    - nist-sp800-190
  fips-mode: false
  stig-ready: true
```

---

## Compliance Frameworks

SecureForge enforces the following compliance frameworks via `forge-scan.py`:

| Framework | Config File | Key Requirements |
|---|---|---|
| CIS Docker Benchmark 1.6 | `configs/compliance/cis-docker-benchmark.yaml` | Non-root user, trusted base, no privileged mode, read-only FS |
| NIST SP 800-190 | `configs/compliance/nist-sp800-190.yaml` | Image content security, registry controls, orchestration hardening |
| DISA STIG Container | `configs/compliance/stig-container.yaml` | DoD-specific hardening, FIPS crypto, audit logging |
| FIPS 140-3 | `configs/compliance/fips-140-3.yaml` | Approved algorithms, key management, module validation |

---

## RBAC Model

SecureForge uses a four-tier role model:

| Role | Permissions |
|---|---|
| `admin` | All operations including role management |
| `image-builder` | Build, push, tag images; generate SBOMs |
| `security-auditor` | Scan images, view SBOMs, run compliance audits, view changelogs |
| `viewer` | Pull and inspect images, view SBOMs |

Policies are defined in `policies/rbac/` and enforced via OPA.

```bash
# Check if user can build images
python cli/forge-rbac.py check \
  --principal user@example.com \
  --action image:build \
  --resource registry.internal/secureforge/python3

# Apply updated RBAC policies
python cli/forge-rbac.py apply --policy policies/rbac/policies.yaml
```

---

## Pipeline Integration

### GitHub Actions

Three ready-to-use workflows are provided in `pipeline/github-actions/`:

| Workflow | Trigger | Function |
|---|---|---|
| `build-and-sign.yml` | Push to main, PR | Build → Sign → SBOM → Scan → Push |
| `nightly-rebuild.yml` | Cron (2 AM UTC) | CVE-triggered nightly rebuilds |
| `compliance-gate.yml` | Before promotion | Hard compliance gate for prod promotion |

### Tekton

Tekton pipeline and tasks are in `pipeline/tekton/`:
- `pipeline.yaml` — Full build/sign/scan/push pipeline
- `tasks.yaml` — Individual reusable tasks

### Make

```bash
# Build all base images
make build-base

# Build all application images
make build-all

# Run full compliance audit
make audit

# Sign all images
make sign

# Push everything to registry
make push
```

---

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feat/my-feature`
3. Follow the image config schema for new image types
4. Ensure all new images pass the compliance gate: `make audit`
5. Sign your commits: `git commit -S`
6. Submit a pull request against `main`

### Adding a New Image Config

1. Create `configs/images/<name>.yaml` following the schema
2. Test: `python cli/forge-build.py build --config configs/images/<name>.yaml --dry-run`
3. Scan: `python cli/forge-scan.py --config configs/images/<name>.yaml`
4. Document in this README

### Code Standards

- All Python code must pass `ruff` linting
- All YAML configs must validate against the SecureForge schema
- All changes require a changelog entry
- Signed commits are required for merges to `main`
