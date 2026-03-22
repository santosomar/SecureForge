#!/usr/bin/env python3
"""
forge-build.py — SecureForge Image Builder
Builds minimal, distroless OCI images from YAML config files.
Equivalent to Chainguard's apko tool.

Usage:
    forge-build.py build   --config <yaml> [options]
    forge-build.py publish --image <ref>   [options]
    forge-build.py inspect --config <yaml> | --image <ref>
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
import time
from pathlib import Path
from typing import Any

import yaml

__version__ = "1.0.0"
BUILDER_ID = "secureforge-build-v1"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
log = logging.getLogger("forge-build")


# ──────────────────────────────────────────────────────────────────────────────
# Config parsing
# ──────────────────────────────────────────────────────────────────────────────

class SecureForgeConfig:
    """Parses and validates a SecureForge ImageConfig YAML."""

    REQUIRED_FIELDS = {"metadata", "contents", "accounts", "entrypoint"}

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        if not self.path.exists():
            raise FileNotFoundError(f"Config not found: {path}")
        with self.path.open() as f:
            self.raw = yaml.safe_load(f)
        self._validate()

    def _validate(self) -> None:
        if self.raw.get("apiVersion") != "secureforge.io/v1":
            raise ValueError("apiVersion must be 'secureforge.io/v1'")
        if self.raw.get("kind") != "ImageConfig":
            raise ValueError("kind must be 'ImageConfig'")
        missing = self.REQUIRED_FIELDS - set(self.raw.keys())
        if missing:
            raise ValueError(f"Config missing required fields: {missing}")

    @property
    def name(self) -> str:
        return self.raw["metadata"]["name"]

    @property
    def version(self) -> str:
        return str(self.raw["metadata"].get("version", "latest"))

    @property
    def description(self) -> str:
        return self.raw["metadata"].get("description", "")

    @property
    def maintainer(self) -> str:
        return self.raw["metadata"].get("maintainer", "")

    @property
    def labels(self) -> dict:
        return self.raw["metadata"].get("labels", {})

    @property
    def repositories(self) -> list:
        return self.raw["contents"].get("repositories", [])

    @property
    def packages(self) -> list:
        return self.raw["contents"].get("packages", [])

    @property
    def users(self) -> list:
        return self.raw["accounts"].get("users", [])

    @property
    def groups(self) -> list:
        return self.raw["accounts"].get("groups", [])

    @property
    def run_as(self) -> int:
        return int(self.raw["accounts"].get("run-as", 65532))

    @property
    def entrypoint_cmd(self) -> str:
        return self.raw["entrypoint"].get("command", "")

    @property
    def entrypoint_shell(self) -> bool:
        return bool(self.raw["entrypoint"].get("shell", False))

    @property
    def entrypoint_args(self) -> list:
        return self.raw["entrypoint"].get("args", [])

    @property
    def environment(self) -> dict:
        return self.raw.get("environment", {})

    @property
    def archs(self) -> list:
        return self.raw.get("archs", ["x86_64"])

    @property
    def annotations(self) -> dict:
        return self.raw.get("annotations", {})

    @property
    def security(self) -> dict:
        return self.raw.get("security", {})

    @property
    def compliance(self) -> dict:
        return self.raw.get("compliance", {})

    @property
    def paths(self) -> list:
        return self.raw.get("paths", [])


# ──────────────────────────────────────────────────────────────────────────────
# Dockerfile generation
# ──────────────────────────────────────────────────────────────────────────────

class DockerfileGenerator:
    """Generates multi-stage Dockerfiles from SecureForge configs."""

    # Map wolfi arch names to Docker platform names
    ARCH_MAP = {
        "x86_64": "linux/amd64",
        "aarch64": "linux/arm64",
        "armv7": "linux/arm/v7",
    }

    def __init__(self, config: SecureForgeConfig, variant: str = "distroless") -> None:
        self.config = config
        self.variant = variant

    def _docker_platforms(self) -> str:
        platforms = [self.ARCH_MAP.get(a, f"linux/{a}") for a in self.config.archs]
        return ",".join(platforms)

    def _repo_add_commands(self) -> list[str]:
        cmds = []
        for repo in self.config.repositories:
            name = repo.get("name", "")
            url = repo.get("url", "")
            key = repo.get("key", "")
            if url.startswith("file://"):
                continue
            if key:
                cmds.append(f"RUN wget -q -O /etc/apk/keys/{name}.pub '{key}'")
            cmds.append(f"RUN echo '{url}' >> /etc/apk/repositories")
        return cmds

    def _install_commands(self) -> list[str]:
        if not self.config.packages:
            return []
        pkg_list = " ".join(self.config.packages)
        cmds = [
            f"RUN apk update --no-cache && \\",
            f"    apk add --no-cache {pkg_list} && \\",
            f"    rm -rf /var/cache/apk/*",
        ]
        if self.variant == "distroless":
            cmds.append(
                "RUN rm -rf /usr/share/doc /usr/share/man /var/log "
                "/tmp /var/tmp /root /usr/bin/apk /etc/apk"
            )
        return cmds

    def _user_group_commands(self) -> list[str]:
        cmds = []
        for group in self.config.groups:
            gname = group.get("groupname", "nonroot")
            gid = group.get("gid", 65532)
            cmds.append(f"RUN addgroup -g {gid} -S {gname} 2>/dev/null || true")
        for user in self.config.users:
            uname = user.get("username", "nonroot")
            uid = user.get("uid", 65532)
            gid = user.get("gid", 65532)
            cmds.append(
                f"RUN adduser -u {uid} -G {self._gname(gid)} -S -D -H {uname} 2>/dev/null || true"
            )
        return cmds

    def _gname(self, gid: int) -> str:
        for group in self.config.groups:
            if group.get("gid") == gid:
                return group.get("groupname", "nonroot")
        return "nonroot"

    def _env_instructions(self) -> list[str]:
        if not self.config.environment:
            return []
        env_pairs = " \\\n    ".join(
            f'{k}="{v}"' for k, v in self.config.environment.items()
        )
        return [f"ENV {env_pairs}"]

    def _label_instructions(self) -> list[str]:
        labels = {
            "org.opencontainers.image.title": self.config.name,
            "org.opencontainers.image.version": self.config.version,
            "org.opencontainers.image.description": self.config.description,
            "org.opencontainers.image.created": datetime.datetime.utcnow().isoformat() + "Z",
            "org.secureforge.builder": BUILDER_ID,
            "org.secureforge.variant": self.variant,
        }
        labels.update(self.config.labels)
        labels.update(self.config.annotations)
        label_pairs = " \\\n    ".join(f'"{k}"="{v}"' for k, v in labels.items())
        return [f"LABEL {label_pairs}"]

    def _entrypoint_instruction(self) -> str:
        cmd = self.config.entrypoint_cmd
        args = self.config.entrypoint_args
        if self.config.entrypoint_shell:
            return f'ENTRYPOINT ["/bin/sh", "-c", "{cmd}"]'
        parts = [cmd] + args
        return "ENTRYPOINT " + json.dumps(parts)

    def generate(self) -> str:
        lines = [
            "# AUTO-GENERATED by forge-build.py — DO NOT EDIT MANUALLY",
            f"# SecureForge Image: {self.config.name}:{self.config.version}",
            f"# Variant: {self.variant}",
            f"# Generated: {datetime.datetime.utcnow().isoformat()}Z",
            "",
            "# ── Stage 1: Package Download & Verification ──────────────────────────────",
            "FROM alpine:3.19 AS package-fetch",
            "RUN apk add --no-cache wget ca-certificates",
        ]

        lines += self._repo_add_commands()
        lines.append("")

        lines += [
            "# ── Stage 2: Root Filesystem Assembly ─────────────────────────────────────",
            "FROM alpine:3.19 AS rootfs-builder",
            "COPY --from=package-fetch /etc/apk/keys/ /etc/apk/keys/",
            "COPY --from=package-fetch /etc/apk/repositories /etc/apk/repositories",
            "",
        ]

        lines += self._install_commands()
        lines.append("")
        lines += self._user_group_commands()
        lines.append("")

        if self.variant == "dev":
            lines += [
                "# Dev variant: include shell and basic tools",
                "RUN apk add --no-cache bash busybox-extras curl",
            ]

        lines += [
            "",
            "# ── Stage 3: Final Minimal Image ───────────────────────────────────────────",
        ]
        if self.variant == "distroless":
            lines.append("FROM scratch AS final")
            lines.append("COPY --from=rootfs-builder / /")
        else:
            lines.append("FROM alpine:3.19 AS final")
            lines.append("COPY --from=rootfs-builder / /")

        lines.append("")
        lines += self._env_instructions()
        lines.append("")
        lines += self._label_instructions()
        lines.append("")

        security = self.config.security
        if security.get("drop-capabilities"):
            caps = security["drop-capabilities"]
            lines.append(f"# Runtime security — set via compose/k8s: drop {caps}")

        lines.append(f"USER {self.config.run_as}")
        lines.append("")

        if self.config.paths:
            for path_entry in self.config.paths:
                p = path_entry.get("path", "")
                ptype = path_entry.get("type", "directory")
                if ptype == "directory":
                    lines.append(f"RUN mkdir -p {p}")

        lines.append(self._entrypoint_instruction())
        lines.append("")

        return "\n".join(lines)


# ──────────────────────────────────────────────────────────────────────────────
# SLSA Provenance
# ──────────────────────────────────────────────────────────────────────────────

def generate_slsa_provenance(config: SecureForgeConfig, image_ref: str, git_sha: str) -> dict:
    now = datetime.datetime.utcnow().isoformat() + "Z"
    return {
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [
            {
                "name": image_ref.split(":")[0],
                "digest": {"sha256": "TBD-after-build"},
            }
        ],
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "predicate": {
            "builder": {
                "id": f"https://secureforge.internal/builder/{BUILDER_ID}"
            },
            "buildType": "https://secureforge.io/build/v1",
            "invocation": {
                "configSource": {
                    "uri": f"git+https://secureforge.internal/configs",
                    "digest": {"sha1": git_sha},
                    "entryPoint": str(config.path),
                }
            },
            "metadata": {
                "buildStartedOn": now,
                "buildFinishedOn": now,
                "completeness": {
                    "parameters": True,
                    "environment": False,
                    "materials": True,
                },
                "reproducible": False,
            },
            "materials": [
                {
                    "uri": repo.get("url", ""),
                    "digest": {"sha256": "TBD"},
                }
                for repo in config.repositories
            ],
            "buildConfig": {
                "version": __version__,
                "packages": config.packages,
                "archs": config.archs,
                "variant": "distroless",
            },
        },
    }


# ──────────────────────────────────────────────────────────────────────────────
# Build runner
# ──────────────────────────────────────────────────────────────────────────────

class ImageBuilder:
    """Orchestrates the image build process."""

    def __init__(
        self,
        config: SecureForgeConfig,
        tag: str,
        archs: list[str],
        variant: str = "distroless",
        output_dir: str = "./build",
        dry_run: bool = False,
        push: bool = False,
        sign: bool = False,
        sbom: bool = False,
        slsa: bool = False,
        verbose: bool = False,
    ) -> None:
        self.config = config
        self.tag = tag
        self.archs = archs or config.archs
        self.variant = variant
        self.output_dir = Path(output_dir)
        self.dry_run = dry_run
        self.push = push
        self.sign = sign
        self.sbom = sbom
        self.slsa = slsa
        self.verbose = verbose
        self.build_id = hashlib.sha256(
            f"{tag}{time.time()}".encode()
        ).hexdigest()[:12]

    def _run(self, cmd: list[str], env: dict | None = None) -> subprocess.CompletedProcess:
        log.info("Running: %s", " ".join(cmd))
        if self.dry_run:
            log.info("[DRY RUN] Would execute: %s", " ".join(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        result = subprocess.run(
            cmd,
            capture_output=not self.verbose,
            text=True,
            env={**os.environ, **(env or {})},
        )
        if result.returncode != 0:
            log.error("Command failed: %s", result.stderr)
            raise RuntimeError(f"Command failed with exit code {result.returncode}")
        return result

    def _get_git_sha(self) -> str:
        try:
            result = subprocess.run(
                ["git", "rev-parse", "--short", "HEAD"],
                capture_output=True,
                text=True,
            )
            return result.stdout.strip() or "unknown"
        except Exception:
            return "unknown"

    def _write_dockerfile(self) -> Path:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        generator = DockerfileGenerator(self.config, self.variant)
        dockerfile_content = generator.generate()
        dockerfile_path = self.output_dir / f"Dockerfile.{self.config.name}"
        dockerfile_path.write_text(dockerfile_content)
        log.info("Generated Dockerfile at %s", dockerfile_path)
        return dockerfile_path

    def _get_platforms(self) -> str:
        arch_map = {
            "x86_64": "linux/amd64",
            "aarch64": "linux/arm64",
            "armv7": "linux/arm/v7",
        }
        return ",".join(arch_map.get(a, f"linux/{a}") for a in self.archs)

    def _write_provenance(self, git_sha: str) -> Path:
        provenance = generate_slsa_provenance(self.config, self.tag, git_sha)
        provenance_path = self.output_dir / f"provenance-{self.config.name}.json"
        provenance_path.write_text(json.dumps(provenance, indent=2))
        log.info("Generated SLSA provenance at %s", provenance_path)
        return provenance_path

    def _write_build_report(self, git_sha: str, elapsed: float) -> dict:
        report = {
            "builder_version": __version__,
            "build_id": self.build_id,
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "git_sha": git_sha,
            "config": str(self.config.path),
            "image_name": self.config.name,
            "image_version": self.config.version,
            "tag": self.tag,
            "archs": self.archs,
            "variant": self.variant,
            "packages": self.config.packages,
            "elapsed_seconds": round(elapsed, 2),
            "dry_run": self.dry_run,
            "actions": {
                "push": self.push,
                "sign": self.sign,
                "sbom": self.sbom,
                "slsa": self.slsa,
            },
            "status": "success",
        }
        report_path = self.output_dir / f"build-report-{self.config.name}.json"
        report_path.write_text(json.dumps(report, indent=2))
        log.info("Build report written to %s", report_path)
        return report

    def build(self) -> dict:
        start = time.time()
        git_sha = self._get_git_sha()
        log.info("Starting build: %s (build-id: %s)", self.tag, self.build_id)
        log.info("Config: %s | Packages: %d | Archs: %s", self.config.name, len(self.config.packages), self.archs)

        dockerfile_path = self._write_dockerfile()

        platforms = self._get_platforms()
        build_cmd = [
            "docker", "buildx", "build",
            "--platform", platforms,
            "--file", str(dockerfile_path),
            "--tag", self.tag,
            "--build-arg", f"SECUREFORGE_VERSION={__version__}",
            "--build-arg", f"BUILD_ID={self.build_id}",
            "--build-arg", f"GIT_SHA={git_sha}",
            "--label", f"org.secureforge.build-id={self.build_id}",
            "--label", f"org.secureforge.git-sha={git_sha}",
            "--provenance=true" if self.slsa else "--provenance=false",
        ]

        if self.push:
            build_cmd.append("--push")
        else:
            build_cmd.append("--load")

        build_cmd.append(".")
        self._run(build_cmd)

        if self.slsa:
            self._write_provenance(git_sha)

        if self.sbom:
            log.info("Generating SBOM...")
            sbom_cmd = [
                "python3",
                str(Path(__file__).parent / "forge-sbom.py"),
                "--image", self.tag,
                "--format", "spdx-json",
                "--output", str(self.output_dir / f"{self.config.name}-sbom.spdx.json"),
            ]
            if not self.dry_run:
                try:
                    self._run(sbom_cmd)
                except Exception as e:
                    log.warning("SBOM generation failed (non-fatal): %s", e)

        if self.sign and self.push:
            log.info("Signing image...")
            sign_cmd = [
                "python3",
                str(Path(__file__).parent / "forge-sign.py"),
                "sign",
                "--image", self.tag,
                "--keyless" if not os.environ.get("COSIGN_KEY") else "",
            ]
            sign_cmd = [c for c in sign_cmd if c]
            if not self.dry_run:
                try:
                    self._run(sign_cmd)
                except Exception as e:
                    log.warning("Signing failed (non-fatal): %s", e)

        elapsed = time.time() - start
        report = self._write_build_report(git_sha, elapsed)
        log.info("Build complete in %.1fs: %s", elapsed, self.tag)
        return report


# ──────────────────────────────────────────────────────────────────────────────
# Subcommand handlers
# ──────────────────────────────────────────────────────────────────────────────

def cmd_build(args: argparse.Namespace) -> int:
    try:
        config = SecureForgeConfig(args.config)
    except (FileNotFoundError, ValueError) as e:
        log.error("Config error: %s", e)
        return 1

    tag = args.tag or f"secureforge/{config.name}:{config.version}"
    archs = args.arch.split(",") if args.arch else config.archs

    if args.dry_run:
        log.info("=== DRY RUN MODE ===")
        log.info("Would build image: %s", tag)
        log.info("Packages (%d): %s", len(config.packages), ", ".join(config.packages))
        log.info("Architectures: %s", archs)
        gen = DockerfileGenerator(config, args.variant)
        print("\n" + "─" * 60)
        print("GENERATED DOCKERFILE:")
        print("─" * 60)
        print(gen.generate())
        return 0

    builder = ImageBuilder(
        config=config,
        tag=tag,
        archs=archs,
        variant=args.variant,
        output_dir=args.output_dir,
        dry_run=args.dry_run,
        push=args.push,
        sign=args.sign,
        sbom=args.sbom,
        slsa=args.slsa,
        verbose=args.verbose,
    )
    try:
        report = builder.build()
        if args.json:
            print(json.dumps(report, indent=2))
        return 0
    except RuntimeError as e:
        log.error("Build failed: %s", e)
        return 1


def cmd_publish(args: argparse.Namespace) -> int:
    if not args.image:
        log.error("--image is required for publish")
        return 1
    registry = args.registry or "registry.internal"
    dest = f"{registry}/{args.image}"
    log.info("Pushing %s to %s", args.image, dest)
    cmd = ["docker", "tag", args.image, dest]
    if not args.dry_run:
        result = subprocess.run(cmd, text=True)
        if result.returncode != 0:
            log.error("Tag failed")
            return 1
        push_cmd = ["docker", "push", dest]
        result2 = subprocess.run(push_cmd, text=True)
        if result2.returncode != 0:
            log.error("Push failed")
            return 1
    log.info("Published: %s", dest)
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    if args.config:
        try:
            config = SecureForgeConfig(args.config)
        except (FileNotFoundError, ValueError) as e:
            log.error("Config error: %s", e)
            return 1
        info = {
            "name": config.name,
            "version": config.version,
            "description": config.description,
            "maintainer": config.maintainer,
            "packages": config.packages,
            "package_count": len(config.packages),
            "archs": config.archs,
            "run_as": config.run_as,
            "entrypoint": config.entrypoint_cmd,
            "security": config.security,
            "compliance_frameworks": config.compliance.get("frameworks", []),
        }
        print(json.dumps(info, indent=2))
    elif args.image:
        log.info("Inspecting image: %s", args.image)
        result = subprocess.run(
            ["docker", "inspect", args.image],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            log.error("docker inspect failed: %s", result.stderr)
            return 1
        print(result.stdout)
    else:
        log.error("Provide --config or --image for inspect")
        return 1
    return 0


# ──────────────────────────────────────────────────────────────────────────────
# Argument parsing
# ──────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forge-build",
        description="SecureForge Image Builder — builds distroless OCI images from YAML configs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              forge-build.py build --config configs/images/python3.yaml --dry-run
              forge-build.py build --config configs/images/nodejs.yaml --tag registry/node:20 --push --sign --sbom
              forge-build.py inspect --config configs/images/go.yaml
              forge-build.py publish --image secureforge/python3:3.12.3 --registry registry.internal
        """),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="subcommand", required=True)

    # build
    build_p = sub.add_parser("build", help="Build an image from a config file")
    build_p.add_argument("--config", required=True, help="Path to SecureForge ImageConfig YAML")
    build_p.add_argument("--tag", help="Image tag (registry/repo/name:version)")
    build_p.add_argument("--arch", help="Comma-separated architectures (x86_64,aarch64)")
    build_p.add_argument("--variant", choices=["distroless", "dev"], default="distroless")
    build_p.add_argument("--output-dir", default="./build", help="Output directory for artifacts")
    build_p.add_argument("--push", action="store_true", help="Push image after build")
    build_p.add_argument("--sign", action="store_true", help="Sign image after build")
    build_p.add_argument("--sbom", action="store_true", help="Generate SBOM after build")
    build_p.add_argument("--slsa", action="store_true", help="Generate SLSA provenance")
    build_p.add_argument("--dry-run", action="store_true", help="Preview without executing")
    build_p.add_argument("--json", action="store_true", help="Output build report as JSON")
    build_p.add_argument("--verbose", "-v", action="store_true", help="Verbose logging")

    # publish
    pub_p = sub.add_parser("publish", help="Push a built image to a registry")
    pub_p.add_argument("--image", required=True, help="Local image reference")
    pub_p.add_argument("--registry", help="Registry host (default: registry.internal)")
    pub_p.add_argument("--sign", action="store_true", help="Sign after pushing")
    pub_p.add_argument("--dry-run", action="store_true")
    pub_p.add_argument("--verbose", "-v", action="store_true")

    # inspect
    ins_p = sub.add_parser("inspect", help="Inspect a config or built image")
    ins_p.add_argument("--config", help="Path to SecureForge ImageConfig YAML")
    ins_p.add_argument("--image", help="Image reference to inspect")
    ins_p.add_argument("--verbose", "-v", action="store_true")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    handlers = {
        "build": cmd_build,
        "publish": cmd_publish,
        "inspect": cmd_inspect,
    }
    handler = handlers.get(args.subcommand)
    if handler:
        return handler(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
