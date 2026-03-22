#!/usr/bin/env python3
"""
forge-changelog.py — SecureForge Changelog Generator
Generates version-by-version audit changelogs for container images.
Compares package lists, highlights CVE fixes, tracks config changes.

Usage:
    forge-changelog.py --image <name> --from <tag> --to <tag> [options]
    forge-changelog.py --image <name> --to <tag> [options]  (vs previous)
    forge-changelog.py --image <name> --list-versions [options]
"""

import argparse
import datetime
import json
import logging
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import yaml

__version__ = "1.0.0"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
log = logging.getLogger("forge-changelog")


# ──────────────────────────────────────────────────────────────────────────────
# Image metadata extraction
# ──────────────────────────────────────────────────────────────────────────────

class ImageMetadata:
    """Extracts metadata from an OCI image for changelog comparison."""

    def __init__(self, image_ref: str) -> None:
        self.image_ref = image_ref
        self._data: dict | None = None

    def _inspect(self) -> dict:
        if self._data is not None:
            return self._data
        result = subprocess.run(
            ["docker", "inspect", self.image_ref],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            log.warning("docker inspect failed for %s", self.image_ref)
            self._data = {}
            return self._data
        try:
            data = json.loads(result.stdout)
            self._data = data[0] if data else {}
        except (json.JSONDecodeError, IndexError):
            self._data = {}
        return self._data

    @property
    def labels(self) -> dict:
        return self._inspect().get("Config", {}).get("Labels", {}) or {}

    @property
    def created(self) -> str:
        return self._inspect().get("Created", "")

    @property
    def image_id(self) -> str:
        return self._inspect().get("Id", "")[:12]

    @property
    def digest(self) -> str:
        repo_digests = self._inspect().get("RepoDigests", [])
        return repo_digests[0].split("@")[-1] if repo_digests else ""

    @property
    def user(self) -> str:
        return self._inspect().get("Config", {}).get("User", "")

    @property
    def entrypoint(self) -> list:
        return self._inspect().get("Config", {}).get("Entrypoint", []) or []

    @property
    def env(self) -> dict:
        env_list = self._inspect().get("Config", {}).get("Env", []) or []
        result = {}
        for item in env_list:
            k, _, v = item.partition("=")
            result[k] = v
        return result

    def get_packages(self) -> list[dict]:
        """Extract package list from image (via syft, trivy, or docker label)."""
        # Try syft first
        for backend in ("syft", "trivy"):
            result = subprocess.run(
                [backend, "version"],
                capture_output=True,
            )
            if result.returncode == 0:
                return self._extract_with(backend)

        # Fallback: use label
        pkg_label = self.labels.get("org.secureforge.packages", "")
        if pkg_label:
            packages = []
            for entry in pkg_label.split(","):
                name, _, version = entry.strip().partition("@")
                packages.append({"name": name.strip(), "version": version.strip()})
            return packages
        return []

    def _extract_with(self, backend: str) -> list[dict]:
        if backend == "syft":
            cmd = ["syft", self.image_ref, "--output", "json", "--quiet"]
        else:
            cmd = ["trivy", "image", "--format", "json", "--quiet", "--list-all-pkgs", self.image_ref]

        result = subprocess.run(cmd, capture_output=True, text=True)
        packages = []
        if result.returncode not in (0, 1):
            return []

        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return []

        if backend == "syft":
            for artifact in data.get("artifacts", []):
                packages.append({
                    "name": artifact.get("name", ""),
                    "version": artifact.get("version", ""),
                    "type": artifact.get("type", ""),
                    "purl": artifact.get("purl", ""),
                    "licenses": artifact.get("licenses", []),
                })
        else:
            for res in data.get("Results", []):
                for pkg in res.get("Packages", []) or []:
                    packages.append({
                        "name": pkg.get("Name", ""),
                        "version": pkg.get("Version", ""),
                        "type": res.get("Type", ""),
                        "purl": pkg.get("PkgIdentifier", {}).get("PURL", ""),
                        "licenses": pkg.get("Licenses", []),
                    })
        return packages


# ──────────────────────────────────────────────────────────────────────────────
# Package diff engine
# ──────────────────────────────────────────────────────────────────────────────

class PackageDiff:
    """Computes the package-level diff between two image versions."""

    def __init__(self, from_packages: list[dict], to_packages: list[dict]) -> None:
        self.from_map = {p["name"]: p for p in from_packages}
        self.to_map = {p["name"]: p for p in to_packages}

    def added(self) -> list[dict]:
        return [
            self.to_map[name]
            for name in sorted(set(self.to_map) - set(self.from_map))
        ]

    def removed(self) -> list[dict]:
        return [
            self.from_map[name]
            for name in sorted(set(self.from_map) - set(self.to_map))
        ]

    def updated(self) -> list[dict]:
        results = []
        for name in sorted(set(self.from_map) & set(self.to_map)):
            from_ver = self.from_map[name].get("version", "")
            to_ver = self.to_map[name].get("version", "")
            if from_ver != to_ver:
                results.append({
                    "name": name,
                    "from_version": from_ver,
                    "to_version": to_ver,
                    "type": self.to_map[name].get("type", ""),
                })
        return results

    def unchanged(self) -> list[dict]:
        results = []
        for name in sorted(set(self.from_map) & set(self.to_map)):
            from_ver = self.from_map[name].get("version", "")
            to_ver = self.to_map[name].get("version", "")
            if from_ver == to_ver:
                results.append(self.to_map[name])
        return results

    def summary(self) -> dict:
        return {
            "added": len(self.added()),
            "removed": len(self.removed()),
            "updated": len(self.updated()),
            "unchanged": len(self.unchanged()),
        }


# ──────────────────────────────────────────────────────────────────────────────
# CVE diff engine
# ──────────────────────────────────────────────────────────────────────────────

def get_cve_data(image: str) -> list[dict]:
    """Get CVE data for an image via trivy."""
    for backend in ("trivy",):
        result = subprocess.run([backend, "version"], capture_output=True)
        if result.returncode == 0:
            cmd = ["trivy", "image", "--format", "json", "--quiet", image]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode not in (0, 1):
                return []
            try:
                data = json.loads(r.stdout)
            except json.JSONDecodeError:
                return []
            vulns = []
            for res in data.get("Results", []):
                for v in res.get("Vulnerabilities", []) or []:
                    vulns.append({
                        "id": v.get("VulnerabilityID", ""),
                        "package": v.get("PkgName", ""),
                        "severity": v.get("Severity", ""),
                        "title": v.get("Title", ""),
                        "fixed_version": v.get("FixedVersion", ""),
                    })
            return vulns
    return []


def compute_cve_diff(from_vulns: list[dict], to_vulns: list[dict]) -> dict:
    from_ids = {v["id"] for v in from_vulns}
    to_ids = {v["id"] for v in to_vulns}
    fixed = [v for v in from_vulns if v["id"] not in to_ids]
    introduced = [v for v in to_vulns if v["id"] not in from_ids]
    return {
        "fixed": fixed,
        "introduced": introduced,
        "fixed_count": len(fixed),
        "introduced_count": len(introduced),
    }


# ──────────────────────────────────────────────────────────────────────────────
# Changelog formatters
# ──────────────────────────────────────────────────────────────────────────────

def format_markdown(
    image_name: str,
    from_ref: str,
    to_ref: str,
    pkg_diff: PackageDiff,
    cve_diff: dict,
    from_meta: ImageMetadata,
    to_meta: ImageMetadata,
) -> str:
    now = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        f"# Changelog: {image_name}",
        f"",
        f"**From:** `{from_ref}`  ",
        f"**To:** `{to_ref}`  ",
        f"**Generated:** {now}  ",
        f"**Generator:** forge-changelog.py v{__version__}",
        "",
        "---",
        "",
        "## Summary",
        "",
        f"| Change Type | Count |",
        f"|---|---|",
        f"| Packages Added | {len(pkg_diff.added())} |",
        f"| Packages Removed | {len(pkg_diff.removed())} |",
        f"| Packages Updated | {len(pkg_diff.updated())} |",
        f"| CVEs Fixed | {cve_diff.get('fixed_count', 'N/A')} |",
        f"| CVEs Introduced | {cve_diff.get('introduced_count', 'N/A')} |",
        "",
    ]

    # CVE fixes (most important — show first)
    fixed_cves = cve_diff.get("fixed", [])
    if fixed_cves:
        lines += ["## Security Fixes", ""]
        for cve in sorted(fixed_cves, key=lambda x: x.get("severity", "")):
            lines.append(
                f"- **{cve['id']}** ({cve['severity']}) — `{cve['package']}`: {cve['title']}"
            )
        lines.append("")

    introduced_cves = cve_diff.get("introduced", [])
    if introduced_cves:
        lines += ["## ⚠ New CVEs", ""]
        for cve in introduced_cves:
            lines.append(
                f"- **{cve['id']}** ({cve['severity']}) — `{cve['package']}`: {cve['title']}"
            )
        lines.append("")

    # Package updates
    updated = pkg_diff.updated()
    if updated:
        lines += ["## Package Updates", ""]
        lines.append(f"| Package | From | To |")
        lines.append(f"|---|---|---|")
        for pkg in updated:
            lines.append(f"| `{pkg['name']}` | `{pkg['from_version']}` | `{pkg['to_version']}` |")
        lines.append("")

    # Added packages
    added = pkg_diff.added()
    if added:
        lines += ["## Packages Added", ""]
        for pkg in added:
            lines.append(f"- `{pkg['name']}` @ `{pkg.get('version', '')}`")
        lines.append("")

    # Removed packages
    removed = pkg_diff.removed()
    if removed:
        lines += ["## Packages Removed", ""]
        for pkg in removed:
            lines.append(f"- `{pkg['name']}` @ `{pkg.get('version', '')}`")
        lines.append("")

    # Image metadata diff
    lines += ["## Image Metadata", ""]
    lines.append(f"| Field | From | To |")
    lines.append(f"|---|---|---|")
    lines.append(f"| Created | `{from_meta.created[:19]}` | `{to_meta.created[:19]}` |")
    lines.append(f"| User | `{from_meta.user}` | `{to_meta.user}` |")
    lines.append(f"| Build ID | `{from_meta.labels.get('org.secureforge.build-id', 'N/A')}` | `{to_meta.labels.get('org.secureforge.build-id', 'N/A')}` |")
    lines.append("")

    return "\n".join(lines)


def format_json_changelog(
    image_name: str,
    from_ref: str,
    to_ref: str,
    pkg_diff: PackageDiff,
    cve_diff: dict,
    from_meta: ImageMetadata,
    to_meta: ImageMetadata,
) -> str:
    changelog = {
        "schema": "secureforge-changelog/v1",
        "generated_at": datetime.datetime.utcnow().isoformat() + "Z",
        "generator": f"forge-changelog.py v{__version__}",
        "image": image_name,
        "from": {
            "ref": from_ref,
            "created": from_meta.created,
            "digest": from_meta.digest,
            "build_id": from_meta.labels.get("org.secureforge.build-id", ""),
        },
        "to": {
            "ref": to_ref,
            "created": to_meta.created,
            "digest": to_meta.digest,
            "build_id": to_meta.labels.get("org.secureforge.build-id", ""),
        },
        "changes": {
            "packages": {
                "summary": pkg_diff.summary(),
                "added": pkg_diff.added(),
                "removed": pkg_diff.removed(),
                "updated": pkg_diff.updated(),
            },
            "cve": cve_diff,
        },
    }
    return json.dumps(changelog, indent=2)


# ──────────────────────────────────────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────────────────────────────────────

def run(args: argparse.Namespace) -> int:
    image_name = args.image
    from_tag = args.from_tag or "previous"
    to_tag = args.to or "latest"

    registry_prefix = getattr(args, "registry", "") or ""
    if registry_prefix and not image_name.startswith(registry_prefix):
        from_ref = f"{registry_prefix}/{image_name}:{from_tag}"
        to_ref = f"{registry_prefix}/{image_name}:{to_tag}"
    else:
        from_ref = f"{image_name}:{from_tag}"
        to_ref = f"{image_name}:{to_tag}"

    log.info("Comparing %s → %s", from_ref, to_ref)

    from_meta = ImageMetadata(from_ref)
    to_meta = ImageMetadata(to_ref)

    log.info("Extracting package list from FROM image...")
    from_packages = from_meta.get_packages()
    log.info("Extracting package list from TO image...")
    to_packages = to_meta.get_packages()

    log.info("FROM packages: %d | TO packages: %d", len(from_packages), len(to_packages))

    pkg_diff = PackageDiff(from_packages, to_packages)

    cve_diff = {"fixed": [], "introduced": [], "fixed_count": 0, "introduced_count": 0}
    if args.cve_highlights:
        log.info("Fetching CVE data (this may take a moment)...")
        from_vulns = get_cve_data(from_ref)
        to_vulns = get_cve_data(to_ref)
        cve_diff = compute_cve_diff(from_vulns, to_vulns)

    output_format = args.format
    if output_format == "markdown":
        content = format_markdown(image_name, from_ref, to_ref, pkg_diff, cve_diff, from_meta, to_meta)
    elif output_format == "json":
        content = format_json_changelog(image_name, from_ref, to_ref, pkg_diff, cve_diff, from_meta, to_meta)
    elif output_format == "html":
        md = format_markdown(image_name, from_ref, to_ref, pkg_diff, cve_diff, from_meta, to_meta)
        content = f"<html><body><pre>{md}</pre></body></html>"
    else:
        log.error("Unknown format: %s", output_format)
        return 1

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(content)
        log.info("Changelog written to %s", out)
    else:
        print(content)

    # Print quick summary
    summary = pkg_diff.summary()
    log.info(
        "Diff: +%d added, -%d removed, ~%d updated | CVEs: %d fixed, %d new",
        summary["added"], summary["removed"], summary["updated"],
        cve_diff["fixed_count"], cve_diff["introduced_count"],
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forge-changelog",
        description="SecureForge Changelog Generator — audit-quality image changelogs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              # Compare two versions
              forge-changelog.py --image secureforge/python3 --from 3.12.2 --to 3.12.3

              # With CVE diff
              forge-changelog.py --image secureforge/python3 --from 3.12.2 --to 3.12.3 --cve-highlights

              # JSON output
              forge-changelog.py --image secureforge/python3 --from 3.12.2 --to 3.12.3 --format json

              # Save to file
              forge-changelog.py --image secureforge/node --from 20.10 --to 20.11 \
                --format markdown --output changelogs/node-20.11.md
        """),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--image", required=True, help="Image name (without tag)")
    parser.add_argument("--from", dest="from_tag", help="Source version/tag")
    parser.add_argument("--to", required=True, help="Target version/tag")
    parser.add_argument("--registry", help="Registry prefix")
    parser.add_argument("--format", choices=["markdown", "json", "html"], default="markdown")
    parser.add_argument("--diff", action="store_true", help="Show full package diff")
    parser.add_argument("--cve-highlights", action="store_true", help="Include CVE diff (slow)")
    parser.add_argument("--output", "-o", help="Output file path")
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
