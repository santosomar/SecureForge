#!/usr/bin/env python3
"""
forge-package.py — SecureForge Package Builder
Builds APK/DEB packages from YAML pipeline definitions.
Equivalent to Chainguard's melange tool.

Usage:
    forge-package.py build  --config <yaml> [options]
    forge-package.py sign   --package <file> [options]
    forge-package.py verify --package <file> [options]
    forge-package.py list   [--config-dir <dir>]
"""

import argparse
import datetime
import hashlib
import json
import logging
import os
import shutil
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
log = logging.getLogger("forge-package")


# ──────────────────────────────────────────────────────────────────────────────
# Package config parsing
# ──────────────────────────────────────────────────────────────────────────────

class PackageConfig:
    """Parses a SecureForge package pipeline YAML (melange-style)."""

    REQUIRED_FIELDS = {"package", "pipeline"}

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        if not self.path.exists():
            raise FileNotFoundError(f"Package config not found: {path}")
        with self.path.open() as f:
            self.raw = yaml.safe_load(f)
        self._validate()

    def _validate(self) -> None:
        if self.raw.get("apiVersion") not in ("secureforge.io/v1", "secureforge.io/v1alpha1"):
            raise ValueError("apiVersion must be 'secureforge.io/v1'")
        if self.raw.get("kind") not in ("PackageBuild", "PackageConfig"):
            raise ValueError("kind must be 'PackageBuild'")
        missing = self.REQUIRED_FIELDS - set(self.raw.keys())
        if missing:
            raise ValueError(f"Package config missing fields: {missing}")

    @property
    def name(self) -> str:
        return self.raw["package"]["name"]

    @property
    def version(self) -> str:
        return str(self.raw["package"]["version"])

    @property
    def epoch(self) -> int:
        return int(self.raw["package"].get("epoch", 0))

    @property
    def description(self) -> str:
        return self.raw["package"].get("description", "")

    @property
    def license(self) -> str:
        return self.raw["package"].get("license", "")

    @property
    def url(self) -> str:
        return self.raw["package"].get("url", "")

    @property
    def dependencies(self) -> dict:
        return self.raw["package"].get("dependencies", {})

    @property
    def runtime_deps(self) -> list[str]:
        return self.dependencies.get("runtime", [])

    @property
    def build_deps(self) -> list[str]:
        env = self.raw.get("environment", {})
        return env.get("packages", [])

    @property
    def pipeline(self) -> list[dict]:
        return self.raw.get("pipeline", [])

    @property
    def subpackages(self) -> list[dict]:
        return self.raw.get("subpackages", [])

    @property
    def archs(self) -> list[str]:
        return self.raw.get("archs", ["x86_64", "aarch64"])

    @property
    def environment_vars(self) -> dict:
        env = self.raw.get("environment", {})
        return env.get("environment", {})

    @property
    def source_url(self) -> str:
        for step in self.pipeline:
            if "uses" in step and step["uses"] == "fetch":
                return step.get("with", {}).get("uri", "")
        return ""


# ──────────────────────────────────────────────────────────────────────────────
# Build script generator
# ──────────────────────────────────────────────────────────────────────────────

class BuildScriptGenerator:
    """Generates shell build scripts from pipeline definitions."""

    BUILTIN_USES = {
        "fetch": "_builtin_fetch",
        "autoconf/configure": "_builtin_configure",
        "cmake/configure": "_builtin_cmake",
        "make": "_builtin_make",
        "strip": "_builtin_strip",
        "split/dev": "_builtin_split_dev",
    }

    def __init__(self, config: PackageConfig, work_dir: str) -> None:
        self.config = config
        self.work_dir = Path(work_dir)

    def _builtin_fetch(self, step: dict) -> list[str]:
        with_ = step.get("with", {})
        uri = with_.get("uri", "")
        expected_sha = with_.get("expected-sha256", "")
        lines = [
            f'# Fetch source',
            f'SRCDIR="${{WORK}}/src"',
            f'mkdir -p "$SRCDIR"',
            f'curl -fSL "{uri}" -o "$SRCDIR/source.tar.gz"',
        ]
        if expected_sha:
            lines += [
                f'echo "{expected_sha}  $SRCDIR/source.tar.gz" | sha256sum -c -',
            ]
        lines += [
            'tar xzf "$SRCDIR/source.tar.gz" -C "$SRCDIR" --strip-components=1',
        ]
        return lines

    def _builtin_configure(self, step: dict) -> list[str]:
        with_ = step.get("with", {})
        opts = with_.get("opts", "")
        return [
            'cd "$SRCDIR"',
            './autogen.sh 2>/dev/null || true',
            f'./configure --prefix=/usr {opts}',
        ]

    def _builtin_cmake(self, step: dict) -> list[str]:
        with_ = step.get("with", {})
        opts = with_.get("opts", "")
        return [
            'BUILDDIR="${WORK}/build"',
            'mkdir -p "$BUILDDIR"',
            'cd "$BUILDDIR"',
            f'cmake "$SRCDIR" -DCMAKE_INSTALL_PREFIX=/usr {opts}',
        ]

    def _builtin_make(self, step: dict) -> list[str]:
        with_ = step.get("with", {})
        targets = with_.get("targets", "")
        return [
            f'make -j"$(nproc)" {targets}',
            f'make DESTDIR="${{DESTDIR}}" install',
        ]

    def _builtin_strip(self, _: dict) -> list[str]:
        return [
            'find "${DESTDIR}" -type f -exec strip --strip-unneeded {} + 2>/dev/null || true',
        ]

    def _builtin_split_dev(self, _: dict) -> list[str]:
        return [
            '# Split development files into -dev subpackage',
            'mkdir -p "${DESTDIR}-dev"',
            'mv "${DESTDIR}/usr/include" "${DESTDIR}-dev/usr/include" 2>/dev/null || true',
            'mv "${DESTDIR}/usr/lib/pkgconfig" "${DESTDIR}-dev/usr/lib/pkgconfig" 2>/dev/null || true',
        ]

    def _render_step(self, step: dict) -> list[str]:
        lines = []
        name = step.get("name", "")
        if name:
            lines.append(f"# ── Step: {name} ──")

        if "uses" in step:
            uses = step["uses"]
            method_name = self.BUILTIN_USES.get(uses)
            if method_name:
                method = getattr(self, method_name)
                lines += method(step)
            else:
                lines.append(f"# WARN: unknown 'uses' directive: {uses}")
        elif "runs" in step:
            lines.append(step["runs"])

        lines.append("")
        return lines

    def generate(self) -> str:
        cfg = self.config
        build_deps_str = " ".join(cfg.build_deps) if cfg.build_deps else ""
        env_exports = "\n".join(f'export {k}="{v}"' for k, v in cfg.environment_vars.items())

        header = textwrap.dedent(f"""\
            #!/bin/sh
            # AUTO-GENERATED by forge-package.py — DO NOT EDIT
            # Package: {cfg.name}-{cfg.version}
            # Generated: {datetime.datetime.utcnow().isoformat()}Z
            set -euo pipefail

            # ── Environment ───────────────────────────────────────────────────
            PACKAGE="{cfg.name}"
            VERSION="{cfg.version}"
            EPOCH="{cfg.epoch}"
            WORK="{self.work_dir}/work/{cfg.name}-{cfg.version}"
            SRCDIR="${{WORK}}/src"
            DESTDIR="${{WORK}}/destdir"
            PKGDIR="{self.work_dir}/packages"

            export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            {env_exports}

            # ── Setup ─────────────────────────────────────────────────────────
            mkdir -p "$WORK" "$SRCDIR" "$DESTDIR" "$PKGDIR"

        """)

        if build_deps_str:
            header += textwrap.dedent(f"""\
                # ── Install build dependencies ────────────────────────────────────
                apk add --no-cache {build_deps_str}

            """)

        body_lines = []
        for step in cfg.pipeline:
            body_lines += self._render_step(step)

        footer = textwrap.dedent(f"""\
            # ── Package assembly ──────────────────────────────────────────────
            cd "${{DESTDIR}}"

            # Create APK package structure
            mkdir -p "${{PKGDIR}}"
            PKGFILE="${{PKGDIR}}/{cfg.name}-{cfg.version}-r{cfg.epoch}.apk"

            # Generate package control file
            cat > "${{WORK}}/PKGINFO" <<EOF
            pkgname = {cfg.name}
            pkgver = {cfg.version}-r{cfg.epoch}
            arch = $(uname -m)
            size = $(du -sb "${{DESTDIR}}" | cut -f1)
            pkgdesc = {cfg.description}
            url = {cfg.url}
            builddate = $(date +%s)
            packager = SecureForge Package Builder v{__version__}
            license = {cfg.license}
            EOF

            # Pack into tar.gz (APK format)
            tar czf "${{PKGFILE}}" -C "${{DESTDIR}}" .
            echo "Package built: ${{PKGFILE}}"
            echo "SHA256: $(sha256sum "${{PKGFILE}}" | cut -d' ' -f1)"
        """)

        return header + "\n".join(body_lines) + footer


# ──────────────────────────────────────────────────────────────────────────────
# Provenance tracking
# ──────────────────────────────────────────────────────────────────────────────

def generate_package_provenance(config: PackageConfig) -> dict:
    return {
        "schema-version": "https://secureforge.io/package-provenance/v1",
        "package": {
            "name": config.name,
            "version": config.version,
            "epoch": config.epoch,
            "license": config.license,
            "source_url": config.source_url,
        },
        "built_by": f"forge-package.py v{__version__}",
        "built_at": datetime.datetime.utcnow().isoformat() + "Z",
        "build_deps": config.build_deps,
        "runtime_deps": config.runtime_deps,
    }


# ──────────────────────────────────────────────────────────────────────────────
# Package builder
# ──────────────────────────────────────────────────────────────────────────────

class PackageBuilder:
    def __init__(
        self,
        config: PackageConfig,
        arch: str = "x86_64",
        output_dir: str = "./packages",
        sign: bool = False,
        key_path: str | None = None,
        dry_run: bool = False,
        verbose: bool = False,
    ) -> None:
        self.config = config
        self.arch = arch
        self.output_dir = Path(output_dir)
        self.sign = sign
        self.key_path = key_path
        self.dry_run = dry_run
        self.verbose = verbose

    def _run(self, cmd: list[str]) -> subprocess.CompletedProcess:
        log.info("Running: %s", " ".join(cmd))
        if self.dry_run:
            log.info("[DRY RUN] Would execute: %s", " ".join(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        result = subprocess.run(
            cmd,
            capture_output=not self.verbose,
            text=True,
        )
        if result.returncode != 0:
            log.error("Command failed: %s", result.stderr)
            raise RuntimeError(f"Command exited {result.returncode}")
        return result

    def build(self) -> dict:
        start = time.time()
        log.info("Building package: %s-%s (arch: %s)", self.config.name, self.config.version, self.arch)

        self.output_dir.mkdir(parents=True, exist_ok=True)
        work_dir = self.output_dir / "work"
        work_dir.mkdir(exist_ok=True)

        # Generate build script
        gen = BuildScriptGenerator(self.config, str(self.output_dir))
        script_content = gen.generate()
        script_path = self.output_dir / f"build-{self.config.name}.sh"
        script_path.write_text(script_content)
        script_path.chmod(0o755)
        log.info("Generated build script: %s", script_path)

        if not self.dry_run:
            self._run(["sh", str(script_path)])
        else:
            log.info("[DRY RUN] Would execute build script: %s", script_path)

        # Generate provenance
        provenance = generate_package_provenance(self.config)
        provenance_path = self.output_dir / f"{self.config.name}-provenance.json"
        provenance_path.write_text(json.dumps(provenance, indent=2))

        # Sign if requested
        if self.sign and self.key_path:
            pkg_pattern = str(
                self.output_dir / "packages" / f"{self.config.name}-{self.config.version}*.apk"
            )
            log.info("Signing packages matching: %s", pkg_pattern)
            if not self.dry_run:
                self._run([
                    "python3",
                    str(Path(__file__).parent / "forge-sign.py"),
                    "sign",
                    "--key", self.key_path,
                    "--file", pkg_pattern,
                ])

        elapsed = time.time() - start
        result = {
            "status": "success",
            "package": self.config.name,
            "version": self.config.version,
            "arch": self.arch,
            "output_dir": str(self.output_dir),
            "script": str(script_path),
            "provenance": str(provenance_path),
            "elapsed_seconds": round(elapsed, 2),
            "dry_run": self.dry_run,
        }
        log.info("Package build complete in %.1fs", elapsed)
        return result


# ──────────────────────────────────────────────────────────────────────────────
# Subcommand handlers
# ──────────────────────────────────────────────────────────────────────────────

def cmd_build(args: argparse.Namespace) -> int:
    try:
        config = PackageConfig(args.config)
    except (FileNotFoundError, ValueError) as e:
        log.error("Config error: %s", e)
        return 1

    archs = args.arch.split(",") if args.arch else config.archs
    all_results = []

    for arch in archs:
        builder = PackageBuilder(
            config=config,
            arch=arch,
            output_dir=args.output,
            sign=args.sign,
            key_path=args.key,
            dry_run=args.dry_run,
            verbose=args.verbose,
        )
        try:
            result = builder.build()
            all_results.append(result)
        except RuntimeError as e:
            log.error("Build failed for arch %s: %s", arch, e)
            return 1

    if args.json:
        print(json.dumps(all_results, indent=2))
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    if not args.package:
        log.error("--package is required")
        return 1
    if not args.key:
        log.error("--key is required for package signing")
        return 1
    pkg = Path(args.package)
    if not pkg.exists():
        log.error("Package file not found: %s", pkg)
        return 1
    log.info("Signing package: %s", pkg)
    sig_path = pkg.with_suffix(".sig")
    cmd = ["openssl", "dgst", "-sha256", "-sign", args.key, "-out", str(sig_path), str(pkg)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        log.error("Signing failed: %s", result.stderr)
        return 1
    sha = hashlib.sha256(pkg.read_bytes()).hexdigest()
    log.info("Package signed. SHA256: %s | Sig: %s", sha, sig_path)
    print(json.dumps({"package": str(pkg), "signature": str(sig_path), "sha256": sha}))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    if not args.package:
        log.error("--package is required")
        return 1
    pkg = Path(args.package)
    sig_path = pkg.with_suffix(".sig")
    if not sig_path.exists():
        log.error("Signature file not found: %s", sig_path)
        return 1
    if not args.key:
        log.error("--key (public key) is required for verification")
        return 1
    cmd = [
        "openssl", "dgst", "-sha256", "-verify", args.key,
        "-signature", str(sig_path), str(pkg),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        log.error("Verification FAILED for %s", pkg)
        print(json.dumps({"verified": False, "package": str(pkg)}))
        return 1
    log.info("Signature VALID for %s", pkg)
    print(json.dumps({"verified": True, "package": str(pkg)}))
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir)
    if not config_dir.exists():
        log.error("Config directory not found: %s", config_dir)
        return 1
    packages = []
    for yaml_file in sorted(config_dir.glob("**/*.yaml")):
        try:
            with yaml_file.open() as f:
                raw = yaml.safe_load(f)
            if raw.get("kind") in ("PackageBuild", "PackageConfig"):
                pkg = raw.get("package", {})
                packages.append({
                    "name": pkg.get("name"),
                    "version": pkg.get("version"),
                    "description": pkg.get("description"),
                    "license": pkg.get("license"),
                    "file": str(yaml_file),
                })
        except Exception:
            pass
    if args.json:
        print(json.dumps(packages, indent=2))
    else:
        print(f"{'Name':<30} {'Version':<15} {'License':<15} Description")
        print("─" * 80)
        for p in packages:
            print(f"{p['name'] or '':<30} {p['version'] or '':<15} {p['license'] or '':<15} {p['description'] or ''}")
    return 0


# ──────────────────────────────────────────────────────────────────────────────
# Argument parsing
# ──────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forge-package",
        description="SecureForge Package Builder — builds APK/DEB packages from YAML pipelines",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              forge-package.py build --config configs/packages/openssl-fips.yaml --dry-run
              forge-package.py build --config configs/packages/openssl-fips.yaml --arch x86_64,aarch64 --sign --key /keys/signing.rsa
              forge-package.py sign  --package openssl-fips-3.0.8-r0.apk --key /keys/signing.rsa
              forge-package.py verify --package openssl-fips-3.0.8-r0.apk --key /keys/signing.pub
              forge-package.py list --config-dir configs/packages/
        """),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    # build
    b = sub.add_parser("build", help="Build a package from a pipeline YAML")
    b.add_argument("--config", required=True, help="Path to PackageBuild YAML")
    b.add_argument("--arch", help="Comma-separated architectures")
    b.add_argument("--output", default="./packages", help="Output directory")
    b.add_argument("--sign", action="store_true", help="Sign after build")
    b.add_argument("--key", help="Path to signing private key")
    b.add_argument("--dry-run", action="store_true")
    b.add_argument("--json", action="store_true", help="JSON output")
    b.add_argument("--verbose", "-v", action="store_true")

    # sign
    s = sub.add_parser("sign", help="Sign a built package")
    s.add_argument("--package", required=True, help="Package file path")
    s.add_argument("--key", required=True, help="Signing private key path")
    s.add_argument("--verbose", "-v", action="store_true")

    # verify
    v = sub.add_parser("verify", help="Verify a package signature")
    v.add_argument("--package", required=True, help="Package file path")
    v.add_argument("--key", required=True, help="Public key for verification")
    v.add_argument("--verbose", "-v", action="store_true")

    # list
    l = sub.add_parser("list", help="List available package configs")
    l.add_argument("--config-dir", default="configs/packages", help="Config directory")
    l.add_argument("--json", action="store_true", help="JSON output")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if hasattr(args, "verbose") and args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    handlers = {
        "build": cmd_build,
        "sign": cmd_sign,
        "verify": cmd_verify,
        "list": cmd_list,
    }
    handler = handlers.get(args.subcommand)
    if handler:
        return handler(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
