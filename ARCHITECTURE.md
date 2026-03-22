# SecureForge Architecture

This document describes the detailed technical architecture of the SecureForge enterprise container image ecosystem.

---

## Table of Contents

1. [System Overview](#system-overview)
2. [Build Pipeline Flow](#build-pipeline-flow)
3. [Supply Chain Integrity Model](#supply-chain-integrity-model)
4. [SBOM and Provenance Flow](#sbom-and-provenance-flow)
5. [Compliance Scanning Architecture](#compliance-scanning-architecture)
6. [RBAC and Governance Model](#rbac-and-governance-model)
7. [Registry and Distribution Architecture](#registry-and-distribution-architecture)
8. [Component Interaction Matrix](#component-interaction-matrix)
9. [Data Flows and Schemas](#data-flows-and-schemas)
10. [Security Boundaries](#security-boundaries)

---

## System Overview

SecureForge is composed of seven interacting subsystems:

```
┌─────────────────────────────────────────────────────────────────────┐
│                        SecureForge Platform                         │
│                                                                     │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────────────┐   │
│  │  Config   │  │  Build   │  │  Sign &  │  │   Compliance &   │   │
│  │  Engine   │→ │  Engine  │→ │  Attest  │→ │   Governance     │   │
│  │ (YAML)   │  │(forge-   │  │(forge-   │  │  (forge-scan +   │   │
│  │          │  │ build)   │  │ sign)    │  │   forge-rbac)    │   │
│  └──────────┘  └──────────┘  └──────────┘  └──────────────────┘   │
│                     │              │                  │             │
│                     ▼              ▼                  ▼             │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │                    OCI Registry Layer                        │  │
│  │  Images | SBOMs | Signatures | Provenance | Attestations    │  │
│  └──────────────────────────────────────────────────────────────┘  │
│                              │                                      │
│                              ▼                                      │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │              Audit & Observability Layer                     │  │
│  │   forge-changelog | Audit Logs | Metrics | Alerts           │  │
│  └──────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Build Pipeline Flow

### Full Build Pipeline (CI/CD)

```
 Developer pushes config change
         │
         ▼
 ┌───────────────────┐
 │  GitHub Actions   │  (or Tekton)
 │  build-and-sign   │
 └───────────────────┘
         │
         ▼
 ┌───────────────────────────────────────────────────────────┐
 │                    forge-build.py build                   │
 │                                                           │
 │  1. Parse & validate YAML config                          │
 │     ├── contents.repositories (package sources)           │
 │     ├── contents.packages (package list)                  │
 │     ├── accounts (users/groups)                           │
 │     ├── entrypoint (command)                              │
 │     ├── environment (env vars)                            │
 │     ├── security (hardening flags)                        │
 │     └── compliance (framework tags)                       │
 │                                                           │
 │  2. Resolve package versions from repositories            │
 │     ├── Query wolfi repo for package manifests            │
 │     ├── Verify package signatures (keyring)               │
 │     └── Lock resolved versions to build.lock              │
 │                                                           │
 │  3. Generate multi-stage Dockerfile                       │
 │     ├── Stage 1: package download + verification          │
 │     ├── Stage 2: rootfs assembly                          │
 │     └── Stage 3: final scratch/distroless image           │
 │                                                           │
 │  4. Execute docker buildx build                           │
 │     ├── --platform linux/amd64,linux/arm64                │
 │     ├── --provenance=true (SLSA)                          │
 │     └── --sbom=true (SBOM in build cache)                 │
 │                                                           │
 │  5. Tag with metadata                                     │
 │     ├── <registry>/<repo>/<name>:<version>                │
 │     ├── <registry>/<repo>/<name>:<version>-<git-sha>      │
 │     └── <registry>/<repo>/<name>:latest (if main branch)  │
 │                                                           │
 └───────────────────────────────────────────────────────────┘
         │
         ▼
 ┌───────────────────────────────────┐
 │        forge-sbom.py              │
 │                                   │
 │  Generate SPDX 2.3 JSON SBOM     │
 │  Generate CycloneDX 1.5 JSON SBOM│
 │  Include:                         │
 │    - All packages + versions      │
 │    - License information          │
 │    - Package checksums (SHA256)   │
 │    - Known vulnerabilities        │
 │    - Document namespace           │
 └───────────────────────────────────┘
         │
         ▼
 ┌───────────────────────────────────────────────────────────┐
 │                    forge-sign.py                          │
 │                                                           │
 │  1. Sign image manifest                                   │
 │     └── cosign sign --key cosign.key <image-ref>          │
 │                                                           │
 │  2. Attach SBOM attestation                               │
 │     └── cosign attest --predicate sbom.spdx.json          │
 │                                                           │
 │  3. Attach SLSA provenance                                │
 │     └── cosign attest --predicate provenance.json         │
 │                                                           │
 │  4. Log to Rekor transparency log                         │
 │     └── Immutable audit entry created                     │
 │                                                           │
 └───────────────────────────────────────────────────────────┘
         │
         ▼
 ┌───────────────────────────────────────────────────────────┐
 │                    forge-scan.py                          │
 │                                                           │
 │  CVE Scanning (trivy/grype)                               │
 │    ├── CRITICAL: 0 allowed (gate)                         │
 │    ├── HIGH: 0 allowed (gate)                             │
 │    ├── MEDIUM: reported, not gating                       │
 │    └── LOW: informational                                 │
 │                                                           │
 │  CIS Docker Benchmark 1.6                                 │
 │    ├── Non-root user check                                │
 │    ├── Trusted base image check                           │
 │    ├── Read-only rootfs check                             │
 │    └── Capability drop check                              │
 │                                                           │
 │  NIST SP 800-190 Controls                                 │
 │  DISA STIG Container Checks                               │
 │  FIPS 140-3 Validation                                    │
 │                                                           │
 └───────────────────────────────────────────────────────────┘
         │
         ├── FAIL: Build blocked, Slack/PagerDuty alert
         │
         ▼ PASS
 ┌───────────────────────────────────┐
 │     Push to OCI Registry         │
 │     forge-build.py publish        │
 └───────────────────────────────────┘
         │
         ▼
 ┌───────────────────────────────────┐
 │     forge-changelog.py            │
 │     Generate audit changelog      │
 │     Store in registry as artifact │
 └───────────────────────────────────┘
```

---

## Supply Chain Integrity Model

```
Source Code / Config
        │
        │  ← verified by git commit signing (GPG/SSH)
        ▼
  forge-build.py
        │
        │  ← package signatures verified against keyring
        ▼
  Package Resolution
  (wolfi + local repos)
        │
        │  ← each package APK signed by repo key
        ▼
  Image Build
  (docker buildx)
        │
        │  ← build environment is ephemeral, hermetic
        ▼
  OCI Image Manifest
        │
        │
        ├──────────────────────────────────────────┐
        │                                          │
        ▼                                          ▼
  cosign Signature                     SLSA Provenance
  (stored as OCI artifact)             (attached as attestation)
        │                                          │
        │                                          │
        └──────────────┬───────────────────────────┘
                       │
                       ▼
              Rekor Transparency Log
              (immutable, append-only)
                       │
                       ▼
              OCI Registry
              image + sig + sbom + provenance
```

### Trust Chain

```
Root of Trust: Signing Key (HSM-stored) or OIDC Identity
        │
        ├── signs: Image manifests
        ├── signs: SBOM attestations
        ├── signs: SLSA provenance
        └── logs: Rekor transparency entries

Verification Chain (consumer):
  cosign verify <image> --key cosign.pub
        │
        ├── Checks signature against Rekor log
        ├── Verifies SBOM attestation
        └── Verifies SLSA provenance level
```

---

## SBOM and Provenance Flow

```
┌─────────────────────────────────────────────────────────┐
│                    forge-sbom.py                        │
│                                                         │
│  Input: Built OCI Image                                 │
│                                                         │
│  Extraction:                                            │
│    syft / trivy / custom extractor                      │
│      ├── OS packages (apk, deb, rpm)                   │
│      ├── Language packages (pip, npm, go.sum, pom.xml) │
│      └── Binary analysis                               │
│                                                         │
│  SPDX 2.3 Output:                                      │
│    {                                                    │
│      "spdxVersion": "SPDX-2.3",                        │
│      "dataLicense": "CC0-1.0",                         │
│      "SPDXID": "SPDXRef-DOCUMENT",                     │
│      "documentNamespace": "https://...",               │
│      "packages": [...],                                │
│      "relationships": [...],                           │
│      "files": [...]                                    │
│    }                                                    │
│                                                         │
│  CycloneDX 1.5 Output:                                 │
│    {                                                    │
│      "bomFormat": "CycloneDX",                         │
│      "specVersion": "1.5",                             │
│      "serialNumber": "urn:uuid:...",                   │
│      "components": [...],                              │
│      "vulnerabilities": [...],                         │
│      "services": [...]                                 │
│    }                                                    │
│                                                         │
└─────────────────────────────────────────────────────────┘
        │
        ▼
┌─────────────────────────────────────────────────────────┐
│              SBOM Attestation (forge-sign.py)           │
│                                                         │
│  cosign attest \                                        │
│    --predicate sbom.spdx.json \                        │
│    --type https://spdx.dev/Document \                  │
│    registry/image:tag                                  │
│                                                         │
│  Result: OCI artifact stored at                        │
│    registry/image:sha256-<digest>.att                  │
│                                                         │
└─────────────────────────────────────────────────────────┘

SLSA Provenance (Level 2):
┌─────────────────────────────────────────────────────────┐
│  {                                                      │
│    "_type": "https://in-toto.io/Statement/v0.1",       │
│    "predicateType": "https://slsa.dev/provenance/v0.2",│
│    "predicate": {                                       │
│      "builder": {"id": "https://github.com/..."},      │
│      "buildType": "https://secureforge.io/build/v1",   │
│      "invocation": {                                   │
│        "configSource": {"uri": "...", "digest": {...}} │
│      },                                                │
│      "materials": [...],                               │
│      "buildConfig": {"steps": [...]}                  │
│    }                                                    │
│  }                                                      │
└─────────────────────────────────────────────────────────┘
```

---

## Compliance Scanning Architecture

```
forge-scan.py
│
├── Input Sources
│   ├── OCI Image reference
│   ├── SecureForge config YAML
│   ├── SBOM (if pre-generated)
│   └── Framework selection
│
├── CVE Scanner (pluggable backend)
│   ├── Primary: trivy (image, fs, repo modes)
│   ├── Fallback: grype
│   └── Output: normalized JSON CVE list
│
├── Framework Runners (parallel)
│   │
│   ├── CIS Docker Benchmark 1.6
│   │   ├── Control 4.1: Non-root user
│   │   ├── Control 4.2: Trusted base images
│   │   ├── Control 4.6: Add only required capabilities
│   │   ├── Control 4.9: Run as read-only FS
│   │   └── ... (all 14 image-level controls)
│   │
│   ├── NIST SP 800-190
│   │   ├── 4.1: Image vulnerabilities (maps to CVE scan)
│   │   ├── 4.2: Image configuration defects
│   │   ├── 4.3: Embedded malware
│   │   ├── 4.4: Embedded clear-text secrets
│   │   └── 4.5: Use of untrusted images
│   │
│   ├── DISA STIG (Container Platform)
│   │   ├── CNTR-K8-000010: Non-privileged account
│   │   ├── CNTR-K8-000100: FIPS-approved algorithms
│   │   ├── CNTR-K8-000200: Audit logging
│   │   └── ... (DoD-specific controls)
│   │
│   └── FIPS 140-3
│       ├── Approved cipher suites (TLS 1.2+)
│       ├── Approved hash algorithms (SHA-256+)
│       ├── Approved key exchange (ECDHE, DH ≥ 3072)
│       └── Module validation status
│
└── Report Generation
    ├── JSON: machine-readable, CI-consumable
    ├── Table: human-readable terminal output
    ├── SARIF: GitHub Code Scanning integration
    └── HTML: executive/audit report
```

---

## RBAC and Governance Model

```
┌──────────────────────────────────────────────────────────┐
│                    Identity Provider                     │
│           (OIDC / SAML / LDAP / GitHub)                  │
└──────────────────────────────────────────────────────────┘
                         │
                         │  JWT / token
                         ▼
┌──────────────────────────────────────────────────────────┐
│                  forge-rbac.py                           │
│                                                          │
│  Principal Resolution                                    │
│    user@example.com → {roles: [image-builder]}           │
│    ci-system@sa    → {roles: [image-builder, auditor]}   │
│    auditor@org     → {roles: [security-auditor]}         │
│                                                          │
│  Policy Evaluation (OPA)                                 │
│    Input: {principal, action, resource, context}         │
│    Policy: policies/rbac/policies.yaml → Rego            │
│    Result: allow | deny + reason                         │
│                                                          │
│  Roles → Permissions Mapping                             │
│  ┌────────────────┬─────────────────────────────────┐   │
│  │ Role           │ Permissions                     │   │
│  ├────────────────┼─────────────────────────────────┤   │
│  │ admin          │ *                               │   │
│  │ image-builder  │ image:{build,push,tag}          │   │
│  │                │ sbom:generate                   │   │
│  │ security-      │ image:{scan,inspect}            │   │
│  │   auditor      │ compliance:audit                │   │
│  │                │ sbom:view, changelog:view       │   │
│  │ viewer         │ image:{pull,inspect}            │   │
│  │                │ sbom:view                       │   │
│  └────────────────┴─────────────────────────────────┘   │
│                                                          │
│  Audit Logging                                           │
│    All RBAC decisions → structured JSON log              │
│    {ts, principal, action, resource, result, reason}     │
│                                                          │
└──────────────────────────────────────────────────────────┘
                         │
                         ▼
┌──────────────────────────────────────────────────────────┐
│              Governance Controls                         │
│                                                          │
│  Separation of Duties:                                   │
│    - Builder cannot promote to prod                      │
│    - Auditor cannot build or push                        │
│    - No single user can build AND sign prod images       │
│                                                          │
│  Approval Workflows:                                     │
│    - Prod promotion requires 2 security-auditor reviews  │
│    - FIPS images require ISSO sign-off                   │
│    - Base image changes require admin approval           │
│                                                          │
│  Policy Enforcement Points:                              │
│    - CLI tools (forge-*.py)                              │
│    - CI/CD pipelines (GitHub Actions / Tekton)           │
│    - Registry webhooks (OCI registry admission)          │
│    - Kubernetes admission controller (optional)          │
└──────────────────────────────────────────────────────────┘
```

---

## Registry and Distribution Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   Internal OCI Registry                 │
│              (Harbor / Nexus / ECR / Artifactory)       │
│                                                         │
│  Namespaces:                                            │
│  ┌──────────────────────────────────────────────────┐  │
│  │  secureforge/base/        ← Base images           │  │
│  │  secureforge/             ← App images            │  │
│  │  secureforge/dev/         ← Dev variants          │  │
│  │  secureforge/packages/    ← Package artifacts     │  │
│  └──────────────────────────────────────────────────┘  │
│                                                         │
│  Per-image OCI artifacts:                              │
│  ┌──────────────────────────────────────────────────┐  │
│  │  image:3.12.3             ← Image manifest        │  │
│  │  image:sha256-<d>.sig     ← cosign signature      │  │
│  │  image:sha256-<d>.att     ← SBOM attestation      │  │
│  │  image:sha256-<d>.prv     ← SLSA provenance       │  │
│  │  image:sha256-<d>.chl     ← Changelog artifact    │  │
│  └──────────────────────────────────────────────────┘  │
│                                                         │
│  Replication:                                           │
│    internal-registry → DR registry (real-time)         │
│    internal-registry → air-gap registry (scheduled)    │
│                                                         │
└─────────────────────────────────────────────────────────┘
                          │
              ┌───────────┼───────────┐
              ▼           ▼           ▼
       Kubernetes    CI/CD Sys    Developer
       (pull)        (pull)       (pull/push)
              │
              ▼
    Admission Controller
    (policy enforcement at deploy time)
      ├── Signature verification
      ├── SBOM attestation check
      └── Compliance status check
```

---

## Component Interaction Matrix

| Component | reads from | writes to | depends on |
|---|---|---|---|
| forge-build.py | configs/images/*.yaml | OCI image, Dockerfile, build.lock | docker buildx, wolfi repos |
| forge-package.py | configs/packages/*.yaml | APK/DEB package, provenance | docker buildx, signing key |
| forge-sign.py | OCI image ref, SBOM, provenance | .sig, .att in registry | cosign, Rekor |
| forge-scan.py | OCI image, configs/compliance/ | JSON/SARIF report | trivy/grype, OPA |
| forge-sbom.py | OCI image | SPDX JSON, CycloneDX JSON | syft/trivy |
| forge-changelog.py | Registry (two image refs) | Markdown/JSON changelog | Registry API |
| forge-rbac.py | policies/rbac/*.yaml | Audit log, OPA policies | OPA server |

---

## Data Flows and Schemas

### Build Metadata (SLSA Provenance)

```json
{
  "_type": "https://in-toto.io/Statement/v0.1",
  "subject": [
    {
      "name": "registry.internal/secureforge/python3",
      "digest": {"sha256": "<image-digest>"}
    }
  ],
  "predicateType": "https://slsa.dev/provenance/v0.2",
  "predicate": {
    "builder": {
      "id": "https://github.com/org/secureforge/.github/workflows/build-and-sign.yml"
    },
    "buildType": "https://secureforge.io/build/v1",
    "invocation": {
      "configSource": {
        "uri": "git+https://github.com/org/secureforge",
        "digest": {"sha1": "<commit-sha>"},
        "entryPoint": "configs/images/python3.yaml"
      }
    },
    "metadata": {
      "buildStartedOn": "2026-03-22T00:00:00Z",
      "buildFinishedOn": "2026-03-22T00:03:42Z",
      "completeness": {
        "parameters": true,
        "environment": true,
        "materials": true
      },
      "reproducible": false
    },
    "materials": [
      {
        "uri": "https://packages.wolfi.dev/os",
        "digest": {"sha256": "<package-index-digest>"}
      }
    ]
  }
}
```

---

## Security Boundaries

```
┌─────────────────────────────────────────────────────────┐
│  TRUST BOUNDARY: Build Environment                      │
│                                                         │
│  Trusted:                                               │
│    - SecureForge config files (git-signed)              │
│    - Wolfi package repository (key-verified)            │
│    - CI/CD ephemeral runners (OIDC-authenticated)       │
│                                                         │
│  Untrusted (treated with suspicion):                    │
│    - External package mirrors                           │
│    - User-supplied base images                          │
│    - Runtime environment of built images                │
│                                                         │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│  TRUST BOUNDARY: Registry                               │
│                                                         │
│  Consumers must verify before pulling for production:   │
│    1. cosign verify <image> --key cosign.pub            │
│    2. cosign verify-attestation --type spdx <image>     │
│    3. Compliance status check (via forge-scan.py)       │
│                                                         │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│  TRUST BOUNDARY: Runtime (Kubernetes)                   │
│                                                         │
│  Admission controller checks at pod creation:           │
│    - Valid cosign signature from SecureForge key         │
│    - SBOM attestation present                           │
│    - Not older than 30 days (nightly rebuild enforces)  │
│    - Compliance level matches namespace policy           │
│                                                         │
└─────────────────────────────────────────────────────────┘
```
