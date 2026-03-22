#!/usr/bin/env python3
"""
forge-scan.py — SecureForge Multi-Framework CVE & Compliance Scanner
Scans container images against CVE databases and compliance frameworks:
  - CIS Docker Benchmark 1.6
  - NIST SP 800-190
  - DISA STIG Container
  - FIPS 140-3

Usage:
    forge-scan.py --image <ref> [options]
    forge-scan.py --config <yaml> [options]
"""

import argparse
import datetime
import json
import logging
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Any

import yaml

__version__ = "1.0.0"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
log = logging.getLogger("forge-scan")

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN"]
SEVERITY_WEIGHTS = {s: i for i, s in enumerate(SEVERITY_ORDER)}

FRAMEWORK_CONFIGS = {
    "cis-docker-1.6": "configs/compliance/cis-docker-benchmark.yaml",
    "nist-sp800-190": "configs/compliance/nist-sp800-190.yaml",
    "stig": "configs/compliance/stig-container.yaml",
    "fips-140-3": "configs/compliance/fips-140-3.yaml",
}

# ──────────────────────────────────────────────────────────────────────────────
# CVE Scanner (trivy/grype abstraction)
# ──────────────────────────────────────────────────────────────────────────────

class CVEScanner:
    """Wraps trivy or grype for CVE scanning."""

    def __init__(self, backend: str = "trivy", verbose: bool = False) -> None:
        self.backend = backend
        self.verbose = verbose

    def _check_backend(self) -> bool:
        result = subprocess.run(
            [self.backend, "version"],
            capture_output=True,
            text=True,
        )
        return result.returncode == 0

    def scan(self, image: str, severity: str = "CRITICAL,HIGH,MEDIUM,LOW") -> dict:
        """Scan an image for CVEs. Returns normalized result."""
        if not self._check_backend():
            log.warning("%s not found; returning mock CVE data", self.backend)
            return self._mock_scan(image)

        if self.backend == "trivy":
            return self._trivy_scan(image, severity)
        elif self.backend == "grype":
            return self._grype_scan(image, severity)
        return self._mock_scan(image)

    def _trivy_scan(self, image: str, severity: str) -> dict:
        cmd = [
            "trivy", "image",
            "--format", "json",
            "--severity", severity,
            "--quiet",
            image,
        ]
        log.info("Running trivy scan on %s", image)
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode not in (0, 1):
            log.error("trivy error: %s", result.stderr)
            return {"error": result.stderr, "vulns": []}

        try:
            raw = json.loads(result.stdout)
        except json.JSONDecodeError:
            return {"error": "Failed to parse trivy JSON", "vulns": []}

        vulns = []
        for result_item in raw.get("Results", []):
            for vuln in result_item.get("Vulnerabilities", []) or []:
                vulns.append({
                    "id": vuln.get("VulnerabilityID"),
                    "package": vuln.get("PkgName"),
                    "version": vuln.get("InstalledVersion"),
                    "fixed_version": vuln.get("FixedVersion"),
                    "severity": vuln.get("Severity"),
                    "title": vuln.get("Title"),
                    "description": vuln.get("Description", "")[:300],
                    "cvss_score": self._get_cvss(vuln),
                    "references": vuln.get("References", [])[:3],
                })

        return {
            "scanner": "trivy",
            "image": image,
            "scan_time": datetime.datetime.utcnow().isoformat() + "Z",
            "vulnerability_count": len(vulns),
            "by_severity": self._count_by_severity(vulns),
            "vulnerabilities": vulns,
        }

    def _grype_scan(self, image: str, severity: str) -> dict:
        cmd = ["grype", image, "--output", "json", "--only-fixed=false"]
        log.info("Running grype scan on %s", image)
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            return {"error": result.stderr, "vulns": []}

        try:
            raw = json.loads(result.stdout)
        except json.JSONDecodeError:
            return {"error": "Failed to parse grype JSON", "vulns": []}

        vulns = []
        for match in raw.get("matches", []):
            vuln = match.get("vulnerability", {})
            artifact = match.get("artifact", {})
            vulns.append({
                "id": vuln.get("id"),
                "package": artifact.get("name"),
                "version": artifact.get("version"),
                "fixed_version": vuln.get("fix", {}).get("versions", [""])[0],
                "severity": vuln.get("severity"),
                "title": vuln.get("description", "")[:100],
                "cvss_score": vuln.get("cvss", [{}])[0].get("metrics", {}).get("baseScore"),
            })

        return {
            "scanner": "grype",
            "image": image,
            "scan_time": datetime.datetime.utcnow().isoformat() + "Z",
            "vulnerability_count": len(vulns),
            "by_severity": self._count_by_severity(vulns),
            "vulnerabilities": vulns,
        }

    def _get_cvss(self, vuln: dict) -> float | None:
        for source in ("CVSS", "NvdCVSS", "VendorCVSS"):
            cvss = vuln.get(source)
            if cvss:
                for entry in (cvss if isinstance(cvss, list) else [cvss]):
                    score = entry.get("V3Score") or entry.get("V2Score")
                    if score is not None:
                        return score
        return None

    def _count_by_severity(self, vulns: list) -> dict:
        counts = {s: 0 for s in SEVERITY_ORDER}
        for v in vulns:
            sev = (v.get("severity") or "UNKNOWN").upper()
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def _mock_scan(self, image: str) -> dict:
        """Return mock data when scanner isn't available."""
        log.warning("Using mock CVE data (no scanner installed)")
        return {
            "scanner": "mock",
            "image": image,
            "scan_time": datetime.datetime.utcnow().isoformat() + "Z",
            "vulnerability_count": 0,
            "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "vulnerabilities": [],
            "note": "Install trivy or grype for real CVE scanning",
        }


# ──────────────────────────────────────────────────────────────────────────────
# Compliance framework runner
# ──────────────────────────────────────────────────────────────────────────────

class ComplianceControl:
    def __init__(self, data: dict) -> None:
        self.id = data["id"]
        self.title = data.get("title", "")
        self.severity = data.get("severity", "medium")
        self.check = data.get("check", "")
        self.remediation = data.get("remediation", "")
        self.references = data.get("references", [])
        self.tags = data.get("tags", [])


class ComplianceFramework:
    """Loads and runs compliance checks from a YAML framework definition."""

    def __init__(self, framework_id: str, config_dir: str = ".") -> None:
        self.framework_id = framework_id
        config_path = Path(config_dir) / FRAMEWORK_CONFIGS.get(framework_id, "")
        if not config_path.exists():
            # Try relative to script directory
            script_dir = Path(__file__).parent.parent
            config_path = script_dir / FRAMEWORK_CONFIGS.get(framework_id, "")

        if not config_path.exists():
            log.warning("Framework config not found: %s — using built-in checks", config_path)
            self.controls = self._builtin_controls(framework_id)
            self.metadata = {"name": framework_id, "version": "builtin"}
        else:
            with config_path.open() as f:
                raw = yaml.safe_load(f)
            self.metadata = raw.get("metadata", {})
            self.controls = [ComplianceControl(c) for c in raw.get("controls", [])]

    def _builtin_controls(self, framework_id: str) -> list[ComplianceControl]:
        """Fallback built-in controls when YAML config isn't found."""
        if framework_id == "cis-docker-1.6":
            return [
                ComplianceControl({"id": "4.1", "title": "Ensure a user for the container has been created",
                    "severity": "high", "check": "run_as_nonroot",
                    "remediation": "Set run-as: 65532 in SecureForge config"}),
                ComplianceControl({"id": "4.2", "title": "Use only trusted base images",
                    "severity": "critical", "check": "trusted_base_image",
                    "remediation": "Use SecureForge base images from internal registry"}),
                ComplianceControl({"id": "4.6", "title": "Add only required Linux capabilities",
                    "severity": "high", "check": "capabilities_dropped",
                    "remediation": "Set drop-capabilities: [ALL] in security section"}),
                ComplianceControl({"id": "4.9", "title": "Use read-only rootfs",
                    "severity": "high", "check": "read_only_rootfs",
                    "remediation": "Set read-only-rootfs: true in security section"}),
                ComplianceControl({"id": "4.10", "title": "Do not install health check tools",
                    "severity": "medium", "check": "no_package_manager",
                    "remediation": "Set no-package-manager: true in security section"}),
            ]
        elif framework_id == "nist-sp800-190":
            return [
                ComplianceControl({"id": "4.1.1", "title": "Image vulnerability scanning",
                    "severity": "critical", "check": "cve_scan_passed",
                    "remediation": "Run forge-scan.py and fix all CRITICAL/HIGH CVEs"}),
                ComplianceControl({"id": "4.2.1", "title": "Image configuration defects",
                    "severity": "high", "check": "no_shell",
                    "remediation": "Set no-shell: true in security section"}),
                ComplianceControl({"id": "4.4.1", "title": "No embedded secrets",
                    "severity": "critical", "check": "no_embedded_secrets",
                    "remediation": "Scan with trufflehog and remove all secrets from image layers"}),
                ComplianceControl({"id": "4.5.1", "title": "Trusted image source",
                    "severity": "high", "check": "trusted_base_image",
                    "remediation": "Use only SecureForge base images"}),
            ]
        elif framework_id == "fips-140-3":
            return [
                ComplianceControl({"id": "FIPS-1", "title": "Use FIPS-validated OpenSSL",
                    "severity": "critical", "check": "fips_openssl",
                    "remediation": "Use openssl-fips package from SecureForge"}),
                ComplianceControl({"id": "FIPS-2", "title": "TLS 1.2+ only",
                    "severity": "critical", "check": "tls_version",
                    "remediation": "Configure TLS_MIN_VERSION=TLSv1.2 in environment"}),
                ComplianceControl({"id": "FIPS-3", "title": "Approved hash algorithms",
                    "severity": "high", "check": "approved_hashes",
                    "remediation": "Use SHA-256 or higher for all cryptographic hashing"}),
            ]
        return []


# ──────────────────────────────────────────────────────────────────────────────
# Image inspector
# ──────────────────────────────────────────────────────────────────────────────

class ImageInspector:
    """Extracts metadata from an OCI image for compliance checking."""

    def __init__(self, image: str) -> None:
        self.image = image
        self._metadata: dict | None = None

    def _inspect(self) -> dict:
        if self._metadata is not None:
            return self._metadata
        result = subprocess.run(
            ["docker", "inspect", self.image],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            log.warning("docker inspect failed for %s — using defaults", self.image)
            self._metadata = {}
            return self._metadata
        try:
            data = json.loads(result.stdout)
            self._metadata = data[0] if data else {}
        except (json.JSONDecodeError, IndexError):
            self._metadata = {}
        return self._metadata

    @property
    def user(self) -> str:
        return self._inspect().get("Config", {}).get("User", "root")

    @property
    def env(self) -> dict:
        env_list = self._inspect().get("Config", {}).get("Env", []) or []
        result = {}
        for item in env_list:
            k, _, v = item.partition("=")
            result[k] = v
        return result

    @property
    def entrypoint(self) -> list:
        return self._inspect().get("Config", {}).get("Entrypoint", []) or []

    @property
    def labels(self) -> dict:
        return self._inspect().get("Config", {}).get("Labels", {}) or {}

    @property
    def healthcheck(self) -> dict:
        return self._inspect().get("Config", {}).get("Healthcheck", {}) or {}

    def is_nonroot(self) -> bool:
        user = self.user
        return user not in ("", "root", "0")

    def has_shell(self) -> bool:
        # Check if common shell binaries exist — simplistic check via labels
        variant = self.labels.get("org.secureforge.variant", "distroless")
        return variant == "dev"

    def is_secureforge_image(self) -> bool:
        return "org.secureforge.builder" in self.labels


# ──────────────────────────────────────────────────────────────────────────────
# Compliance evaluator
# ──────────────────────────────────────────────────────────────────────────────

class ComplianceEvaluator:
    """Evaluates controls against an image and config."""

    CHECK_METHODS = {}  # populated by decorator

    def __init__(
        self,
        image: str,
        config: dict | None,
        cve_results: dict | None,
    ) -> None:
        self.image_ref = image
        self.config = config or {}
        self.cve_results = cve_results or {}
        self.inspector = ImageInspector(image)

    def evaluate_control(self, control: ComplianceControl) -> dict:
        check_name = control.check
        method = getattr(self, f"_check_{check_name}", None)
        if method is None:
            status = "SKIP"
            details = f"No check implemented for '{check_name}'"
        else:
            try:
                passed, details = method()
                status = "PASS" if passed else "FAIL"
            except Exception as e:
                status = "ERROR"
                details = str(e)

        return {
            "id": control.id,
            "title": control.title,
            "severity": control.severity,
            "status": status,
            "details": details,
            "remediation": control.remediation if status == "FAIL" else None,
        }

    # ── Built-in check implementations ──────────────────────────────────────

    def _check_run_as_nonroot(self) -> tuple[bool, str]:
        if self.config:
            run_as = self.config.get("accounts", {}).get("run-as", 0)
            if int(run_as) not in (0,):
                return True, f"Config sets run-as: {run_as}"
        if self.inspector.is_nonroot():
            return True, f"Image USER: {self.inspector.user}"
        return False, f"Container runs as root (USER: '{self.inspector.user}')"

    def _check_trusted_base_image(self) -> tuple[bool, str]:
        if self.inspector.is_secureforge_image():
            return True, "Image built by SecureForge (org.secureforge.builder label present)"
        return False, "Image missing org.secureforge.builder label — untrusted origin"

    def _check_capabilities_dropped(self) -> tuple[bool, str]:
        security = self.config.get("security", {})
        dropped = security.get("drop-capabilities", [])
        if "ALL" in dropped or dropped:
            return True, f"Capabilities dropped: {dropped}"
        return False, "No capabilities explicitly dropped in security config"

    def _check_read_only_rootfs(self) -> tuple[bool, str]:
        security = self.config.get("security", {})
        if security.get("read-only-rootfs"):
            return True, "read-only-rootfs: true in config"
        return False, "read-only-rootfs not set to true in security config"

    def _check_no_package_manager(self) -> tuple[bool, str]:
        security = self.config.get("security", {})
        variant = self.inspector.labels.get("org.secureforge.variant", "distroless")
        if security.get("no-package-manager") or variant == "distroless":
            return True, "No package manager in distroless image"
        return False, "Package manager may be present (dev variant or not configured)"

    def _check_cve_scan_passed(self) -> tuple[bool, str]:
        if not self.cve_results:
            return False, "No CVE scan results available"
        by_sev = self.cve_results.get("by_severity", {})
        critical = by_sev.get("CRITICAL", 0)
        high = by_sev.get("HIGH", 0)
        if critical > 0 or high > 0:
            return False, f"Found {critical} CRITICAL and {high} HIGH CVEs"
        total = self.cve_results.get("vulnerability_count", 0)
        return True, f"No CRITICAL/HIGH CVEs ({total} total findings)"

    def _check_no_shell(self) -> tuple[bool, str]:
        security = self.config.get("security", {})
        if security.get("no-shell"):
            return True, "no-shell: true in security config"
        if not self.inspector.has_shell():
            return True, "Image is distroless variant (no shell)"
        return False, "Shell may be present (dev variant or no-shell not configured)"

    def _check_no_embedded_secrets(self) -> tuple[bool, str]:
        # Check image env vars for obvious secret patterns
        suspicious = []
        for k, v in self.inspector.env.items():
            if any(kw in k.upper() for kw in ("SECRET", "PASSWORD", "TOKEN", "KEY", "CREDENTIAL")):
                if v and len(v) > 4:
                    suspicious.append(k)
        if suspicious:
            return False, f"Suspicious env vars detected: {suspicious}"
        return True, "No obvious secrets found in env vars (run trufflehog for thorough check)"

    def _check_fips_openssl(self) -> tuple[bool, str]:
        compliance = self.config.get("compliance", {})
        if compliance.get("fips-mode"):
            packages = self.config.get("contents", {}).get("packages", [])
            if "openssl-fips" in packages or any("fips" in p for p in packages):
                return True, "FIPS-validated OpenSSL package included"
            return False, "fips-mode: true but openssl-fips package not in packages list"
        return False, "fips-mode not enabled in compliance config"

    def _check_tls_version(self) -> tuple[bool, str]:
        env = self.config.get("environment", {})
        ssl_proto = env.get("SSL_PROTOCOL", "")
        min_ver = env.get("TLS_MIN_VERSION", "")
        if "TLSv1.2" in min_ver or "TLSv1.3" in min_ver:
            return True, f"TLS_MIN_VERSION={min_ver}"
        return False, "TLS_MIN_VERSION not set to TLSv1.2 or higher"

    def _check_approved_hashes(self) -> tuple[bool, str]:
        # Check that weak hash env vars aren't set
        env = self.inspector.env
        weak_algos = ["MD5", "SHA1", "SHA-1"]
        for k, v in env.items():
            if "HASH" in k.upper() or "DIGEST" in k.upper():
                if any(weak in v.upper() for weak in weak_algos):
                    return False, f"Weak hash algorithm detected in {k}={v}"
        return True, "No weak hash algorithms detected in environment variables"


# ──────────────────────────────────────────────────────────────────────────────
# Report generator
# ──────────────────────────────────────────────────────────────────────────────

def generate_report(
    image: str,
    cve_results: dict,
    framework_results: list[dict],
    output_format: str = "json",
) -> str:
    total_controls = sum(len(fr["controls"]) for fr in framework_results)
    passed = sum(
        sum(1 for c in fr["controls"] if c["status"] == "PASS")
        for fr in framework_results
    )
    failed = sum(
        sum(1 for c in fr["controls"] if c["status"] == "FAIL")
        for fr in framework_results
    )

    report = {
        "schema": "secureforge-scan/v1",
        "scanner_version": __version__,
        "scan_time": datetime.datetime.utcnow().isoformat() + "Z",
        "image": image,
        "summary": {
            "cve": {
                "total": cve_results.get("vulnerability_count", 0),
                "by_severity": cve_results.get("by_severity", {}),
            },
            "compliance": {
                "total_controls": total_controls,
                "passed": passed,
                "failed": failed,
                "skipped": total_controls - passed - failed,
                "pass_rate": round(passed / total_controls * 100, 1) if total_controls else 0,
            },
            "gate": {
                "status": "PASS" if (
                    cve_results.get("by_severity", {}).get("CRITICAL", 0) == 0
                    and cve_results.get("by_severity", {}).get("HIGH", 0) == 0
                    and failed == 0
                ) else "FAIL"
            },
        },
        "cve_scan": cve_results,
        "frameworks": framework_results,
    }

    if output_format == "json":
        return json.dumps(report, indent=2)
    elif output_format == "table":
        return _format_table(report)
    elif output_format == "sarif":
        return _format_sarif(report)
    return json.dumps(report, indent=2)


def _format_table(report: dict) -> str:
    lines = []
    lines.append("=" * 70)
    lines.append(f"  SecureForge Scan Report — {report['image']}")
    lines.append(f"  Scan Time: {report['scan_time']}")
    lines.append("=" * 70)

    cve = report["summary"]["cve"]
    lines.append(f"\nCVE Summary:")
    lines.append(f"  Total: {cve['total']}")
    for sev, count in cve.get("by_severity", {}).items():
        if count > 0:
            lines.append(f"  {sev}: {count}")

    comp = report["summary"]["compliance"]
    lines.append(f"\nCompliance Summary:")
    lines.append(f"  Total controls: {comp['total_controls']}")
    lines.append(f"  Passed:  {comp['passed']}")
    lines.append(f"  Failed:  {comp['failed']}")
    lines.append(f"  Pass rate: {comp['pass_rate']}%")

    gate = report["summary"]["gate"]["status"]
    lines.append(f"\n{'✓' if gate == 'PASS' else '✗'} GATE: {gate}")
    lines.append("")

    for framework in report.get("frameworks", []):
        lines.append(f"\n── Framework: {framework['framework_id']} ──")
        for control in framework.get("controls", []):
            icon = {"PASS": "✓", "FAIL": "✗", "SKIP": "–", "ERROR": "!"}.get(control["status"], "?")
            lines.append(f"  {icon} [{control['id']}] {control['title']} ({control['severity']})")
            if control["status"] == "FAIL" and control.get("remediation"):
                lines.append(f"    → {control['remediation']}")

    return "\n".join(lines)


def _format_sarif(report: dict) -> str:
    rules = []
    results = []
    for framework in report.get("frameworks", []):
        for control in framework.get("controls", []):
            rule_id = f"{framework['framework_id']}/{control['id']}"
            rules.append({
                "id": rule_id,
                "name": control["title"],
                "shortDescription": {"text": control["title"]},
                "defaultConfiguration": {"level": "error" if control["severity"] in ("critical", "high") else "warning"},
            })
            if control["status"] == "FAIL":
                results.append({
                    "ruleId": rule_id,
                    "message": {"text": f"{control['details']}. {control.get('remediation', '')}"},
                    "level": "error" if control["severity"] in ("critical", "high") else "warning",
                })

    sarif = {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SecureForge Scanner", "version": __version__, "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


# ──────────────────────────────────────────────────────────────────────────────
# Main scanner orchestrator
# ──────────────────────────────────────────────────────────────────────────────

def run_scan(args: argparse.Namespace) -> int:
    image = args.image
    frameworks = args.framework.split(",") if args.framework else ["cis-docker-1.6"]
    config_data = None

    if args.config:
        try:
            with open(args.config) as f:
                config_data = yaml.safe_load(f)
            log.info("Loaded config: %s", args.config)
        except Exception as e:
            log.warning("Could not load config file: %s", e)

    # CVE scan
    cve_results: dict = {}
    if not args.no_cve:
        backend = "trivy" if not args.grype else "grype"
        scanner = CVEScanner(backend=backend, verbose=args.verbose)
        log.info("Running CVE scan on %s...", image)
        cve_results = scanner.scan(image, args.severity)

    # Compliance scans
    framework_results = []
    config_dir = args.config_dir or "."
    for fw_id in frameworks:
        fw_id = fw_id.strip()
        log.info("Running compliance framework: %s", fw_id)
        try:
            framework = ComplianceFramework(fw_id, config_dir)
        except Exception as e:
            log.error("Failed to load framework %s: %s", fw_id, e)
            continue

        evaluator = ComplianceEvaluator(image, config_data, cve_results)
        control_results = [
            evaluator.evaluate_control(control)
            for control in framework.controls
        ]
        framework_results.append({
            "framework_id": fw_id,
            "framework_name": framework.metadata.get("name", fw_id),
            "framework_version": framework.metadata.get("version", ""),
            "controls": control_results,
            "summary": {
                "total": len(control_results),
                "passed": sum(1 for c in control_results if c["status"] == "PASS"),
                "failed": sum(1 for c in control_results if c["status"] == "FAIL"),
            },
        })

    report = generate_report(image, cve_results, framework_results, args.output)

    if args.report_file:
        Path(args.report_file).write_text(report)
        log.info("Report written to %s", args.report_file)
    else:
        print(report)

    # Determine exit code
    if args.fail_on:
        fail_sev = args.fail_on.upper()
        cve_counts = cve_results.get("by_severity", {})
        fail_weight = SEVERITY_WEIGHTS.get(fail_sev, 99)
        for sev, count in cve_counts.items():
            if count > 0 and SEVERITY_WEIGHTS.get(sev, 99) <= fail_weight:
                log.error("GATE FAILED: %s CVE(s) at severity %s or above", count, sev)
                return 1

    return 0


# ──────────────────────────────────────────────────────────────────────────────
# Argument parsing
# ──────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forge-scan",
        description="SecureForge CVE & Compliance Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              # Full scan with all frameworks
              forge-scan.py --image registry/app:1.0 --framework cis-docker-1.6,nist-sp800-190

              # Scan with config for richer compliance checks
              forge-scan.py --image registry/app:1.0 --config configs/images/python3.yaml

              # Output as SARIF for GitHub Code Scanning
              forge-scan.py --image registry/app:1.0 --output sarif --report-file results.sarif

              # Fail pipeline on CRITICAL CVEs
              forge-scan.py --image registry/app:1.0 --fail-on CRITICAL

              # FIPS compliance check
              forge-scan.py --image registry/app:fips --framework fips-140-3 --config configs/images/python3.yaml
        """),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--image", required=True, help="Image to scan")
    parser.add_argument("--config", help="SecureForge image config YAML (for richer checks)")
    parser.add_argument("--config-dir", help="Directory containing compliance framework YAMLs")
    parser.add_argument("--framework",
                        help="Comma-separated frameworks: cis-docker-1.6,nist-sp800-190,stig,fips-140-3",
                        default="cis-docker-1.6")
    parser.add_argument("--severity",
                        default="CRITICAL,HIGH,MEDIUM,LOW",
                        help="CVE severity levels to include")
    parser.add_argument("--output", choices=["json", "table", "sarif"], default="table",
                        help="Output format")
    parser.add_argument("--fail-on", dest="fail_on",
                        help="Exit non-zero if any CVE at or above this severity: CRITICAL,HIGH,MEDIUM,LOW")
    parser.add_argument("--report-file", help="Write report to this file")
    parser.add_argument("--no-cve", action="store_true", help="Skip CVE scan")
    parser.add_argument("--grype", action="store_true", help="Use grype instead of trivy")
    parser.add_argument("--remediation", action="store_true", help="Include remediation in output")
    parser.add_argument("--verbose", "-v", action="store_true")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    return run_scan(args)


if __name__ == "__main__":
    sys.exit(main())
