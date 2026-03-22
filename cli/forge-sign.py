#!/usr/bin/env python3
"""
forge-sign.py — SecureForge Image Signing
Wraps cosign for image signing, SBOM attestation, SLSA provenance attestation,
signature verification, and custom transparency log support.

Usage:
    forge-sign.py sign          --image <ref> [options]
    forge-sign.py verify        --image <ref> [options]
    forge-sign.py attest        --image <ref> --predicate <file> [options]
    forge-sign.py verify-attest --image <ref> --type <type> [options]
    forge-sign.py list-sigs     --image <ref>
"""

import argparse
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
log = logging.getLogger("forge-sign")

# Default Sigstore / Rekor endpoints
DEFAULT_REKOR_URL = "https://rekor.sigstore.dev"
DEFAULT_FULCIO_URL = "https://fulcio.sigstore.dev"

# Predicate type URIs
PREDICATE_TYPES = {
    "spdx": "https://spdx.dev/Document",
    "cyclonedx": "https://cyclonedx.org/bom",
    "slsa": "https://slsa.dev/provenance/v0.2",
    "link": "https://in-toto.io/Link/v0.3",
    "vuln": "https://cosign.sigstore.dev/attestation/vuln/v1",
}


# ──────────────────────────────────────────────────────────────────────────────
# cosign wrapper
# ──────────────────────────────────────────────────────────────────────────────

class CosignWrapper:
    """Thin wrapper around the cosign CLI with structured output."""

    def __init__(
        self,
        key: str | None = None,
        keyless: bool = False,
        rekor_url: str = DEFAULT_REKOR_URL,
        fulcio_url: str = DEFAULT_FULCIO_URL,
        dry_run: bool = False,
        verbose: bool = False,
    ) -> None:
        self.key = key
        self.keyless = keyless
        self.rekor_url = rekor_url
        self.fulcio_url = fulcio_url
        self.dry_run = dry_run
        self.verbose = verbose
        self._check_cosign()

    def _check_cosign(self) -> None:
        if self.dry_run:
            return
        result = subprocess.run(["cosign", "version"], capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(
                "cosign not found. Install from https://docs.sigstore.dev/cosign/installation/"
            )
        if self.verbose:
            log.debug("cosign: %s", result.stdout.strip())

    def _run(self, cmd: list[str], env: dict | None = None) -> subprocess.CompletedProcess:
        log.info("Executing: %s", " ".join(cmd))
        if self.dry_run:
            log.info("[DRY RUN] Would execute: %s", " ".join(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout='{"status":"dry-run"}', stderr="")

        merged_env = {**os.environ, **(env or {})}
        result = subprocess.run(
            cmd,
            capture_output=not self.verbose,
            text=True,
            env=merged_env,
        )
        if result.stdout and self.verbose:
            log.debug("stdout: %s", result.stdout)
        if result.stderr and self.verbose:
            log.debug("stderr: %s", result.stderr)
        return result

    def _key_flags(self) -> list[str]:
        if self.key:
            return ["--key", self.key]
        if self.keyless:
            return ["--keyless"]
        return []

    def sign(self, image: str, annotations: dict | None = None) -> dict:
        """Sign an image manifest."""
        cmd = ["cosign", "sign",
               "--rekor-url", self.rekor_url,
               "--yes",
               *self._key_flags()]

        if annotations:
            for k, v in annotations.items():
                cmd += ["--annotations", f"{k}={v}"]

        if self.keyless and not self.key:
            cmd += ["--fulcio-url", self.fulcio_url]

        cmd.append(image)

        start = time.time()
        result = self._run(cmd, env={"COSIGN_EXPERIMENTAL": "1"} if self.keyless else {})

        status = "success" if result.returncode == 0 else "failed"
        if result.returncode != 0 and not self.dry_run:
            log.error("Signing failed: %s", result.stderr)

        return {
            "action": "sign",
            "image": image,
            "status": status,
            "keyless": self.keyless,
            "key": self.key,
            "rekor_url": self.rekor_url,
            "elapsed_seconds": round(time.time() - start, 2),
            "annotations": annotations or {},
        }

    def verify(self, image: str, certificate_identity: str | None = None,
               certificate_oidc_issuer: str | None = None) -> dict:
        """Verify an image signature."""
        cmd = ["cosign", "verify",
               "--rekor-url", self.rekor_url,
               *self._key_flags()]

        if self.keyless:
            if certificate_identity:
                cmd += ["--certificate-identity", certificate_identity]
            if certificate_oidc_issuer:
                cmd += ["--certificate-oidc-issuer", certificate_oidc_issuer]
            cmd += ["--output", "json"]

        cmd.append(image)

        start = time.time()
        result = self._run(cmd)
        verified = result.returncode == 0

        output = {}
        if verified and result.stdout:
            try:
                output = json.loads(result.stdout) if result.stdout.strip().startswith("[") else {}
            except json.JSONDecodeError:
                output = {"raw": result.stdout}

        return {
            "action": "verify",
            "image": image,
            "verified": verified,
            "keyless": self.keyless,
            "rekor_url": self.rekor_url,
            "elapsed_seconds": round(time.time() - start, 2),
            "details": output,
            "error": result.stderr if not verified else None,
        }

    def attest(self, image: str, predicate_file: str, predicate_type: str) -> dict:
        """Attach a predicate (SBOM, provenance, etc.) as an attestation."""
        pred_path = Path(predicate_file)
        if not pred_path.exists() and not self.dry_run:
            raise FileNotFoundError(f"Predicate file not found: {predicate_file}")

        type_uri = PREDICATE_TYPES.get(predicate_type, predicate_type)
        cmd = [
            "cosign", "attest",
            "--predicate", str(pred_path),
            "--type", type_uri,
            "--rekor-url", self.rekor_url,
            "--yes",
            *self._key_flags(),
        ]
        if self.keyless:
            cmd += ["--fulcio-url", self.fulcio_url]
        cmd.append(image)

        start = time.time()
        result = self._run(cmd, env={"COSIGN_EXPERIMENTAL": "1"} if self.keyless else {})
        status = "success" if result.returncode == 0 else "failed"
        if result.returncode != 0 and not self.dry_run:
            log.error("Attestation failed: %s", result.stderr)

        return {
            "action": "attest",
            "image": image,
            "status": status,
            "predicate_type": predicate_type,
            "predicate_uri": type_uri,
            "predicate_file": str(pred_path),
            "elapsed_seconds": round(time.time() - start, 2),
        }

    def verify_attestation(self, image: str, predicate_type: str,
                            certificate_identity: str | None = None,
                            certificate_oidc_issuer: str | None = None) -> dict:
        """Verify an attestation on an image."""
        type_uri = PREDICATE_TYPES.get(predicate_type, predicate_type)
        cmd = [
            "cosign", "verify-attestation",
            "--type", type_uri,
            "--rekor-url", self.rekor_url,
            *self._key_flags(),
        ]
        if self.keyless:
            if certificate_identity:
                cmd += ["--certificate-identity", certificate_identity]
            if certificate_oidc_issuer:
                cmd += ["--certificate-oidc-issuer", certificate_oidc_issuer]
        cmd.append(image)

        start = time.time()
        result = self._run(cmd)
        verified = result.returncode == 0

        return {
            "action": "verify-attestation",
            "image": image,
            "verified": verified,
            "predicate_type": predicate_type,
            "predicate_uri": type_uri,
            "elapsed_seconds": round(time.time() - start, 2),
            "error": result.stderr if not verified else None,
        }

    def list_signatures(self, image: str) -> dict:
        """List all signatures and attestations for an image."""
        cmd = ["cosign", "tree", image]
        result = self._run(cmd)
        return {
            "action": "list-sigs",
            "image": image,
            "output": result.stdout,
            "status": "success" if result.returncode == 0 else "failed",
        }


# ──────────────────────────────────────────────────────────────────────────────
# Key management helpers
# ──────────────────────────────────────────────────────────────────────────────

def generate_cosign_keypair(key_path: str, dry_run: bool = False) -> dict:
    """Generate a cosign key pair."""
    log.info("Generating cosign key pair at %s.key / %s.pub", key_path, key_path)
    cmd = ["cosign", "generate-key-pair", "--output-key-prefix", key_path]
    if dry_run:
        log.info("[DRY RUN] Would generate keypair")
        return {"status": "dry-run", "private": f"{key_path}.key", "public": f"{key_path}.pub"}
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"Key generation failed: {result.stderr}")
    return {
        "status": "success",
        "private": f"{key_path}.key",
        "public": f"{key_path}.pub",
    }


# ──────────────────────────────────────────────────────────────────────────────
# Subcommand handlers
# ──────────────────────────────────────────────────────────────────────────────

def _make_wrapper(args: argparse.Namespace) -> CosignWrapper:
    return CosignWrapper(
        key=getattr(args, "key", None),
        keyless=getattr(args, "keyless", False),
        rekor_url=getattr(args, "rekor_url", DEFAULT_REKOR_URL),
        fulcio_url=getattr(args, "fulcio_url", DEFAULT_FULCIO_URL),
        dry_run=getattr(args, "dry_run", False),
        verbose=getattr(args, "verbose", False),
    )


def cmd_sign(args: argparse.Namespace) -> int:
    if not args.key and not args.keyless:
        log.warning("Neither --key nor --keyless specified; defaulting to --keyless")
        args.keyless = True
    try:
        wrapper = _make_wrapper(args)
    except RuntimeError as e:
        log.error("%s", e)
        return 1

    annotations = {}
    if args.annotations:
        for ann in args.annotations:
            k, _, v = ann.partition("=")
            annotations[k] = v

    result = wrapper.sign(args.image, annotations=annotations or None)
    print(json.dumps(result, indent=2))
    return 0 if result["status"] in ("success", "dry-run") else 1


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        wrapper = _make_wrapper(args)
    except RuntimeError as e:
        log.error("%s", e)
        return 1

    result = wrapper.verify(
        args.image,
        certificate_identity=getattr(args, "cert_identity", None),
        certificate_oidc_issuer=getattr(args, "cert_issuer", None),
    )
    print(json.dumps(result, indent=2))
    return 0 if result["verified"] or args.dry_run else 1


def cmd_attest(args: argparse.Namespace) -> int:
    if not args.predicate:
        log.error("--predicate FILE is required")
        return 1
    try:
        wrapper = _make_wrapper(args)
    except RuntimeError as e:
        log.error("%s", e)
        return 1
    result = wrapper.attest(args.image, args.predicate, args.type)
    print(json.dumps(result, indent=2))
    return 0 if result["status"] in ("success", "dry-run") else 1


def cmd_verify_attest(args: argparse.Namespace) -> int:
    try:
        wrapper = _make_wrapper(args)
    except RuntimeError as e:
        log.error("%s", e)
        return 1
    result = wrapper.verify_attestation(
        args.image,
        args.type,
        certificate_identity=getattr(args, "cert_identity", None),
        certificate_oidc_issuer=getattr(args, "cert_issuer", None),
    )
    print(json.dumps(result, indent=2))
    return 0 if result["verified"] or args.dry_run else 1


def cmd_list_sigs(args: argparse.Namespace) -> int:
    try:
        wrapper = _make_wrapper(args)
    except RuntimeError as e:
        log.error("%s", e)
        return 1
    result = wrapper.list_signatures(args.image)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(result.get("output", ""))
    return 0


# ──────────────────────────────────────────────────────────────────────────────
# Argument parsing
# ──────────────────────────────────────────────────────────────────────────────

def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--image", required=True, help="Image reference (registry/repo:tag or digest)")
    p.add_argument("--key", help="Path to cosign private key (omit for keyless)")
    p.add_argument("--keyless", action="store_true", help="Use keyless OIDC signing")
    p.add_argument("--rekor-url", default=DEFAULT_REKOR_URL, dest="rekor_url")
    p.add_argument("--fulcio-url", default=DEFAULT_FULCIO_URL, dest="fulcio_url")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--verbose", "-v", action="store_true")
    p.add_argument("--json", action="store_true", help="JSON output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forge-sign",
        description="SecureForge Image Signing — cosign wrapper for signing and attestation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              # Key-based signing
              forge-sign.py sign --image registry/app:1.0 --key cosign.key

              # Keyless signing (OIDC, e.g. in GitHub Actions)
              forge-sign.py sign --image registry/app:1.0 --keyless

              # Verify a signature
              forge-sign.py verify --image registry/app:1.0 --key cosign.pub

              # Attach SPDX SBOM attestation
              forge-sign.py attest --image registry/app:1.0 --predicate sbom.spdx.json --type spdx --key cosign.key

              # Attach SLSA provenance
              forge-sign.py attest --image registry/app:1.0 --predicate provenance.json --type slsa --keyless

              # Verify SBOM attestation
              forge-sign.py verify-attest --image registry/app:1.0 --type spdx --key cosign.pub

              # List all signatures/attestations
              forge-sign.py list-sigs --image registry/app:1.0
        """),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    # sign
    sp = sub.add_parser("sign", help="Sign an image")
    _add_common_flags(sp)
    sp.add_argument("--annotations", nargs="*", help="Annotations key=value (repeatable)")

    # verify
    vp = sub.add_parser("verify", help="Verify an image signature")
    _add_common_flags(vp)
    vp.add_argument("--cert-identity", dest="cert_identity", help="Expected certificate identity (keyless)")
    vp.add_argument("--cert-issuer", dest="cert_issuer", help="Expected OIDC issuer (keyless)")

    # attest
    ap = sub.add_parser("attest", help="Attach attestation to an image")
    _add_common_flags(ap)
    ap.add_argument("--predicate", required=True, help="Predicate file (SBOM, provenance, etc.)")
    ap.add_argument("--type", required=True, choices=list(PREDICATE_TYPES.keys()) + ["custom"],
                    help="Predicate type")

    # verify-attest
    vap = sub.add_parser("verify-attest", help="Verify an attestation")
    _add_common_flags(vap)
    vap.add_argument("--type", required=True, choices=list(PREDICATE_TYPES.keys()) + ["custom"],
                     help="Predicate type to verify")
    vap.add_argument("--cert-identity", dest="cert_identity")
    vap.add_argument("--cert-issuer", dest="cert_issuer")

    # list-sigs
    lp = sub.add_parser("list-sigs", help="List signatures and attestations on an image")
    lp.add_argument("--image", required=True)
    lp.add_argument("--dry-run", action="store_true")
    lp.add_argument("--verbose", "-v", action="store_true")
    lp.add_argument("--json", action="store_true")
    lp.add_argument("--rekor-url", default=DEFAULT_REKOR_URL, dest="rekor_url")
    lp.add_argument("--fulcio-url", default=DEFAULT_FULCIO_URL, dest="fulcio_url")
    lp.add_argument("--key", default=None)
    lp.add_argument("--keyless", action="store_true")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if getattr(args, "verbose", False):
        logging.getLogger().setLevel(logging.DEBUG)

    handlers = {
        "sign": cmd_sign,
        "verify": cmd_verify,
        "attest": cmd_attest,
        "verify-attest": cmd_verify_attest,
        "list-sigs": cmd_list_sigs,
    }
    handler = handlers.get(args.subcommand)
    if handler:
        return handler(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
