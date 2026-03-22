#!/usr/bin/env python3
"""
forge-sbom.py — SecureForge SBOM Generator
Generates SPDX 2.3 and CycloneDX 1.5 SBOMs from OCI images.
Supports attaching SBOMs to images as OCI attestations via cosign.

Usage:
    forge-sbom.py --image <ref> [options]
    forge-sbom.py --dir <path> [options]
"""

import argparse
import datetime
import hashlib
import json
import logging
import os
import subprocess
import sys
import textwrap
import uuid
from pathlib import Path
from typing import Any

import yaml

__version__ = "1.0.0"
SPDX_VERSION = "SPDX-2.3"
CYCLONEDX_VERSION = "1.5"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
log = logging.getLogger("forge-sbom")


# ──────────────────────────────────────────────────────────────────────────────
# Package extraction
# ──────────────────────────────────────────────────────────────────────────────

class PackageExtractor:
    """Extracts package lists from OCI images using syft/trivy or docker."""

    def __init__(self, backend: str = "auto", verbose: bool = False) -> None:
        self.backend = backend
        self.verbose = verbose
        self._resolved_backend = self._resolve_backend()

    def _resolve_backend(self) -> str:
        if self.backend != "auto":
            return self.backend
        for tool in ("syft", "trivy"):
            result = subprocess.run([tool, "version"], capture_output=True)
            if result.returncode == 0:
                log.info("Using backend: %s", tool)
                return tool
        log.warning("No SBOM backend found (syft/trivy). Using docker inspect fallback.")
        return "docker"

    def extract(self, image: str) -> list[dict]:
        """Extract packages from the given image. Returns list of package dicts."""
        if self._resolved_backend == "syft":
            return self._extract_syft(image)
        elif self._resolved_backend == "trivy":
            return self._extract_trivy(image)
        return self._extract_docker(image)

    def _extract_syft(self, image: str) -> list[dict]:
        cmd = ["syft", image, "--output", "json", "--quiet"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            log.error("syft failed: %s", result.stderr)
            return []
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return []

        packages = []
        for artifact in data.get("artifacts", []):
            pkg = {
                "name": artifact.get("name"),
                "version": artifact.get("version", ""),
                "type": artifact.get("type", ""),
                "language": artifact.get("language", ""),
                "licenses": artifact.get("licenses", []),
                "purl": artifact.get("purl", ""),
                "cpes": artifact.get("cpes", []),
                "checksum_sha256": self._get_checksum(artifact),
                "source_location": artifact.get("locations", [{}])[0].get("path", ""),
            }
            packages.append(pkg)
        return packages

    def _extract_trivy(self, image: str) -> list[dict]:
        cmd = ["trivy", "image", "--format", "json", "--quiet", "--list-all-pkgs", image]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode not in (0, 1):
            log.error("trivy failed: %s", result.stderr)
            return []
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return []

        packages = []
        seen = set()
        for res in data.get("Results", []):
            for pkg in res.get("Packages", []) or []:
                key = f"{pkg.get('Name')}-{pkg.get('Version')}"
                if key in seen:
                    continue
                seen.add(key)
                packages.append({
                    "name": pkg.get("Name"),
                    "version": pkg.get("Version", ""),
                    "type": res.get("Type", ""),
                    "language": "",
                    "licenses": pkg.get("Licenses", []),
                    "purl": pkg.get("PkgIdentifier", {}).get("PURL", ""),
                    "cpes": [],
                    "checksum_sha256": "",
                    "source_location": "",
                })
        return packages

    def _extract_docker(self, image: str) -> list[dict]:
        """Fallback: inspect image labels and construct minimal package list."""
        log.info("Using docker inspect fallback for package extraction")
        result = subprocess.run(
            ["docker", "inspect", image],
            capture_output=True,
            text=True,
        )
        packages = []
        if result.returncode == 0:
            try:
                data = json.loads(result.stdout)
                labels = data[0].get("Config", {}).get("Labels", {}) if data else {}
                # SecureForge images store package list in label
                pkg_label = labels.get("org.secureforge.packages", "")
                if pkg_label:
                    for pkg_str in pkg_label.split(","):
                        name, _, version = pkg_str.strip().partition("@")
                        packages.append({
                            "name": name.strip(),
                            "version": version.strip() or "unknown",
                            "type": "apk",
                            "language": "",
                            "licenses": [],
                            "purl": f"pkg:apk/wolfi/{name.strip()}@{version.strip()}",
                            "cpes": [],
                            "checksum_sha256": "",
                            "source_location": "/lib/apk/db/installed",
                        })
            except (json.JSONDecodeError, IndexError):
                pass
        return packages

    def _get_checksum(self, artifact: dict) -> str:
        for loc in artifact.get("locations", []):
            digest = loc.get("fileSystemID", "")
            if digest:
                return digest
        return ""


# ──────────────────────────────────────────────────────────────────────────────
# SPDX 2.3 generator
# ──────────────────────────────────────────────────────────────────────────────

class SPDXGenerator:
    """Generates SPDX 2.3 JSON SBOMs."""

    def __init__(self, namespace_prefix: str = "https://secureforge.internal/sbom") -> None:
        self.namespace_prefix = namespace_prefix

    def generate(self, image: str, packages: list[dict], image_digest: str = "") -> dict:
        doc_id = str(uuid.uuid4())
        now = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        image_name = image.split(":")[0].split("/")[-1]

        spdx_packages = []
        relationships = []

        # Document describes image
        root_spdxid = "SPDXRef-Image"
        spdx_packages.append({
            "SPDXID": root_spdxid,
            "name": image,
            "versionInfo": image.split(":")[-1] if ":" in image else "latest",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "docker",
                "referenceLocator": image,
            }] + ([{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "docker",
                "referenceLocator": f"docker.io/{image}@{image_digest}",
            }] if image_digest else []),
        })

        for i, pkg in enumerate(packages):
            spdxid = f"SPDXRef-Package-{i:04d}-{self._spdx_safe(pkg.get('name', 'unknown'))}"
            ext_refs = []
            if pkg.get("purl"):
                ext_refs.append({
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": pkg["purl"],
                })

            spdx_pkg = {
                "SPDXID": spdxid,
                "name": pkg.get("name", "unknown"),
                "versionInfo": pkg.get("version", ""),
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseDeclared": self._format_licenses(pkg.get("licenses", [])),
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
            if ext_refs:
                spdx_pkg["externalRefs"] = ext_refs
            if pkg.get("checksum_sha256"):
                spdx_pkg["checksums"] = [
                    {"algorithm": "SHA256", "checksumValue": pkg["checksum_sha256"]}
                ]

            spdx_packages.append(spdx_pkg)
            relationships.append({
                "spdxElementId": root_spdxid,
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": spdxid,
            })

        return {
            "spdxVersion": SPDX_VERSION,
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"sbom-{image_name}",
            "documentNamespace": f"{self.namespace_prefix}/{image_name}/{doc_id}",
            "creationInfo": {
                "created": now,
                "creators": [
                    f"Tool: forge-sbom.py v{__version__}",
                    "Organization: SecureForge",
                ],
                "licenseListVersion": "3.21",
            },
            "packages": spdx_packages,
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": root_spdxid,
                }
            ] + relationships,
        }

    def _spdx_safe(self, name: str) -> str:
        return "".join(c if c.isalnum() or c in ("-", "_", ".") else "-" for c in name)

    def _format_licenses(self, licenses: list) -> str:
        if not licenses:
            return "NOASSERTION"
        spdx_licenses = []
        for lic in licenses:
            if isinstance(lic, str):
                spdx_licenses.append(lic.strip())
            elif isinstance(lic, dict):
                spdx_licenses.append(lic.get("value", str(lic)))
        return " AND ".join(spdx_licenses) if spdx_licenses else "NOASSERTION"


# ──────────────────────────────────────────────────────────────────────────────
# CycloneDX 1.5 generator
# ──────────────────────────────────────────────────────────────────────────────

class CycloneDXGenerator:
    """Generates CycloneDX 1.5 JSON SBOMs."""

    def generate(self, image: str, packages: list[dict], vulnerabilities: list[dict] | None = None) -> dict:
        serial = str(uuid.uuid4())
        now = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        image_name = image.split(":")[0].split("/")[-1]
        image_version = image.split(":")[-1] if ":" in image else "latest"

        components = []
        for pkg in packages:
            comp: dict[str, Any] = {
                "type": "library",
                "name": pkg.get("name", "unknown"),
                "version": pkg.get("version", ""),
                "scope": "required",
            }
            if pkg.get("purl"):
                comp["purl"] = pkg["purl"]
            if pkg.get("licenses"):
                comp["licenses"] = [
                    {"license": {"name": lic if isinstance(lic, str) else str(lic)}}
                    for lic in pkg["licenses"]
                ]
            if pkg.get("cpes"):
                comp["cpe"] = pkg["cpes"][0] if pkg["cpes"] else ""
            if pkg.get("checksum_sha256"):
                comp["hashes"] = [{"alg": "SHA-256", "content": pkg["checksum_sha256"]}]
            components.append(comp)

        bom: dict[str, Any] = {
            "bomFormat": "CycloneDX",
            "specVersion": CYCLONEDX_VERSION,
            "serialNumber": f"urn:uuid:{serial}",
            "version": 1,
            "metadata": {
                "timestamp": now,
                "tools": [{
                    "vendor": "SecureForge",
                    "name": "forge-sbom",
                    "version": __version__,
                }],
                "component": {
                    "type": "container",
                    "name": image_name,
                    "version": image_version,
                },
            },
            "components": components,
        }

        if vulnerabilities:
            bom["vulnerabilities"] = [
                {
                    "id": v.get("id", ""),
                    "ratings": [{
                        "source": {"name": "NVD"},
                        "score": v.get("cvss_score"),
                        "severity": v.get("severity", "").lower(),
                    }],
                    "description": v.get("description", ""),
                    "affects": [{"ref": v.get("package", "")}],
                }
                for v in vulnerabilities
            ]

        return bom


# ──────────────────────────────────────────────────────────────────────────────
# Table formatter
# ──────────────────────────────────────────────────────────────────────────────

def format_table(image: str, packages: list[dict]) -> str:
    lines = [
        f"SBOM for: {image}",
        f"Packages: {len(packages)}",
        "",
        f"{'Name':<35} {'Version':<20} {'Type':<10} {'License':<20} PURL",
        "─" * 110,
    ]
    for pkg in packages:
        licenses = pkg.get("licenses", [])
        lic_str = (licenses[0] if isinstance(licenses[0], str) else str(licenses[0])) if licenses else ""
        purl = pkg.get("purl", "")[:50]
        lines.append(
            f"{(pkg.get('name') or ''):<35} "
            f"{(pkg.get('version') or ''):<20} "
            f"{(pkg.get('type') or ''):<10} "
            f"{lic_str:<20} {purl}"
        )
    return "\n".join(lines)


# ──────────────────────────────────────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────────────────────────────────────

def run(args: argparse.Namespace) -> int:
    image = args.image

    log.info("Extracting packages from %s", image)
    extractor = PackageExtractor(
        backend=args.backend if hasattr(args, "backend") else "auto",
        verbose=args.verbose,
    )
    packages = extractor.extract(image)
    log.info("Found %d packages", len(packages))

    if not packages:
        log.warning("No packages extracted — SBOM will be minimal")

    output_content = ""
    output_format = args.format

    if output_format == "spdx-json":
        ns = getattr(args, "namespace", None) or "https://secureforge.internal/sbom"
        gen = SPDXGenerator(namespace_prefix=ns)
        sbom = gen.generate(image, packages)
        output_content = json.dumps(sbom, indent=2)

    elif output_format == "cyclonedx-json":
        gen = CycloneDXGenerator()
        vulns = None
        sbom = gen.generate(image, packages, vulnerabilities=vulns)
        output_content = json.dumps(sbom, indent=2)

    elif output_format == "table":
        output_content = format_table(image, packages)

    else:
        log.error("Unknown format: %s", output_format)
        return 1

    # Write or print
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output_content)
        log.info("SBOM written to %s (%d bytes)", out_path, len(output_content))
    else:
        print(output_content)

    # Attach to image as attestation
    if args.attach:
        if not args.output:
            log.error("--output is required when using --attach")
            return 1
        pred_type = "spdx" if "spdx" in output_format else "cyclonedx"
        log.info("Attaching SBOM as cosign attestation (type: %s)", pred_type)
        sign_cmd = [
            "python3",
            str(Path(__file__).parent / "forge-sign.py"),
            "attest",
            "--image", image,
            "--predicate", args.output,
            "--type", pred_type,
        ]
        if getattr(args, "keyless", False):
            sign_cmd.append("--keyless")
        elif getattr(args, "key", None):
            sign_cmd += ["--key", args.key]

        result = subprocess.run(sign_cmd, text=True)
        if result.returncode != 0:
            log.error("SBOM attestation failed")
            return 1
        log.info("SBOM attached as attestation")

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forge-sbom",
        description="SecureForge SBOM Generator — SPDX 2.3 and CycloneDX 1.5",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              # Generate SPDX SBOM
              forge-sbom.py --image registry/app:1.0 --format spdx-json --output sbom.spdx.json

              # Generate CycloneDX SBOM
              forge-sbom.py --image registry/app:1.0 --format cyclonedx-json --output sbom.cdx.json

              # Print package table
              forge-sbom.py --image registry/app:1.0 --format table

              # Generate and attach as attestation
              forge-sbom.py --image registry/app:1.0 --format spdx-json --output sbom.spdx.json --attach --keyless

              # Use syft backend explicitly
              forge-sbom.py --image registry/app:1.0 --backend syft --format cyclonedx-json
        """),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--image", required=True, help="Image to generate SBOM for")
    parser.add_argument("--format", choices=["spdx-json", "cyclonedx-json", "table"],
                        default="spdx-json", help="Output format")
    parser.add_argument("--output", "-o", help="Output file path (default: stdout)")
    parser.add_argument("--attach", action="store_true",
                        help="Attach SBOM to image as OCI attestation")
    parser.add_argument("--key", help="Signing key for attestation (omit for keyless)")
    parser.add_argument("--keyless", action="store_true", help="Keyless OIDC attestation")
    parser.add_argument("--namespace", help="SPDX document namespace URI prefix")
    parser.add_argument("--backend", choices=["auto", "syft", "trivy", "docker"],
                        default="auto", help="Package extraction backend")
    parser.add_argument("--include-vulns", action="store_true",
                        help="Include vulnerability data in CycloneDX SBOM")
    parser.add_argument("--verbose", "-v", action="store_true")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
