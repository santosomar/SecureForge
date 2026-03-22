#!/usr/bin/env python3
"""
forge-rbac.py — SecureForge RBAC Policy Manager
Manages role-based access control policies backed by OPA (Open Policy Agent).
Generates audit logs for all RBAC actions.

Usage:
    forge-rbac.py apply        --policy <yaml>
    forge-rbac.py check        --principal <id> --action <action> [--resource <id>]
    forge-rbac.py audit        [--since <datetime>] [--principal <id>]
    forge-rbac.py list-roles   [--policy <yaml>]
    forge-rbac.py list-policies [--policy <yaml>]
    forge-rbac.py generate-rego --policy <yaml> --output <file>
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
import uuid
from pathlib import Path
from typing import Any

import yaml

__version__ = "1.0.0"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
log = logging.getLogger("forge-rbac")

DEFAULT_OPA_URL = "http://localhost:8181"
AUDIT_LOG_PATH = Path("./rbac-audit.log")

# ──────────────────────────────────────────────────────────────────────────────
# Built-in role definitions
# ──────────────────────────────────────────────────────────────────────────────

BUILTIN_ROLES = {
    "admin": {
        "description": "Full administrative access to all SecureForge operations",
        "permissions": ["*"],
    },
    "image-builder": {
        "description": "Can build, push, tag images and generate SBOMs",
        "permissions": [
            "image:build",
            "image:push",
            "image:tag",
            "sbom:generate",
            "sbom:view",
            "package:build",
        ],
    },
    "security-auditor": {
        "description": "Read-only security review: scanning, compliance, SBOM, changelogs",
        "permissions": [
            "image:scan",
            "image:inspect",
            "image:pull",
            "compliance:audit",
            "sbom:view",
            "changelog:view",
            "rbac:audit",
        ],
    },
    "viewer": {
        "description": "Read-only access to images and SBOMs",
        "permissions": [
            "image:pull",
            "image:inspect",
            "sbom:view",
        ],
    },
}


# ──────────────────────────────────────────────────────────────────────────────
# Policy parser
# ──────────────────────────────────────────────────────────────────────────────

class RBACPolicy:
    """Parses a SecureForge RBAC policy YAML."""

    def __init__(self, path: str | None = None) -> None:
        self.roles: dict[str, dict] = dict(BUILTIN_ROLES)
        self.policies: list[dict] = []
        self.bindings: list[dict] = []
        self.governance: dict = {}
        self.path = path

        if path:
            self._load(path)

    def _load(self, path: str) -> None:
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Policy file not found: {path}")
        with p.open() as f:
            raw = yaml.safe_load(f)

        if raw.get("kind") == "RBACPolicy":
            for role in raw.get("roles", []):
                self.roles[role["name"]] = {
                    "description": role.get("description", ""),
                    "permissions": role.get("permissions", []),
                }
            self.policies = raw.get("policies", [])
            self.bindings = raw.get("bindings", [])
        elif raw.get("kind") == "GovernanceConfig":
            self.governance = raw

    def get_role_permissions(self, role_name: str) -> list[str]:
        role = self.roles.get(role_name, {})
        return role.get("permissions", [])

    def get_principal_roles(self, principal: str) -> list[str]:
        roles = []
        for binding in self.bindings:
            subjects = binding.get("subjects", [])
            for subject in subjects:
                if subject.get("name") == principal or subject.get("name") == "*":
                    roles.append(binding.get("role", ""))
        return [r for r in roles if r]

    def can(self, principal: str, action: str, resource: str = "*") -> tuple[bool, str]:
        """Check if principal can perform action on resource."""
        principal_roles = self.get_principal_roles(principal)
        if not principal_roles:
            return False, f"Principal '{principal}' has no role bindings"

        for role_name in principal_roles:
            permissions = self.get_role_permissions(role_name)
            for perm in permissions:
                if perm == "*":
                    return True, f"Allowed: role '{role_name}' has wildcard permission"
                if perm == action:
                    return True, f"Allowed: role '{role_name}' has permission '{action}'"
                # Wildcard matching: image:* matches image:build
                if perm.endswith(":*"):
                    perm_prefix = perm[:-2]
                    if action.startswith(perm_prefix + ":"):
                        return True, f"Allowed: role '{role_name}' has permission '{perm}'"

        return False, (
            f"Denied: principal '{principal}' (roles: {principal_roles}) "
            f"lacks permission '{action}'"
        )


# ──────────────────────────────────────────────────────────────────────────────
# OPA integration
# ──────────────────────────────────────────────────────────────────────────────

class OPAClient:
    """Thin client for OPA (Open Policy Agent) API."""

    def __init__(self, url: str = DEFAULT_OPA_URL, timeout: int = 5) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout

    def _check_available(self) -> bool:
        try:
            result = subprocess.run(
                ["curl", "-sf", f"{self.url}/health"],
                capture_output=True,
                timeout=self.timeout,
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False

    def query(self, policy_path: str, input_data: dict) -> dict:
        """Query OPA for a policy decision."""
        if not self._check_available():
            log.debug("OPA not available at %s — using built-in evaluation", self.url)
            return {"available": False}

        payload = json.dumps({"input": input_data})
        cmd = [
            "curl", "-sf",
            "-X", "POST",
            "-H", "Content-Type: application/json",
            "-d", payload,
            f"{self.url}/v1/data/{policy_path}",
        ]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
            if result.returncode != 0:
                return {"available": True, "error": result.stderr}
            return json.loads(result.stdout)
        except (subprocess.TimeoutExpired, json.JSONDecodeError) as e:
            return {"available": True, "error": str(e)}

    def put_policy(self, policy_id: str, rego_content: str) -> bool:
        """Upload a Rego policy to OPA."""
        if not self._check_available():
            log.warning("OPA not available — cannot upload policy")
            return False
        cmd = [
            "curl", "-sf",
            "-X", "PUT",
            "-H", "Content-Type: text/plain",
            "-d", rego_content,
            f"{self.url}/v1/policies/{policy_id}",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        return result.returncode == 0


# ──────────────────────────────────────────────────────────────────────────────
# Rego policy generator
# ──────────────────────────────────────────────────────────────────────────────

def generate_rego(policy: RBACPolicy) -> str:
    """Generate OPA Rego policy from SecureForge RBAC policy."""
    lines = [
        'package secureforge.rbac',
        '',
        '# Auto-generated by forge-rbac.py — DO NOT EDIT',
        f'# Generated: {datetime.datetime.utcnow().isoformat()}Z',
        '',
        'import rego.v1',
        '',
        '# Role → permissions mapping',
        'role_permissions := {',
    ]

    for role_name, role_data in policy.roles.items():
        perms = role_data.get("permissions", [])
        perm_strs = ", ".join(f'"{p}"' for p in perms)
        lines.append(f'    "{role_name}": [{perm_strs}],')

    lines += [
        '}',
        '',
        '# Principal → roles mapping (from bindings)',
        'principal_roles := {',
    ]

    for binding in policy.bindings:
        role = binding.get("role", "")
        for subject in binding.get("subjects", []):
            name = subject.get("name", "")
            lines.append(f'    "{name}": ["{role}"],')

    lines += [
        '}',
        '',
        '# Allow decision',
        'default allow := false',
        '',
        'allow if {',
        '    roles := principal_roles[input.principal]',
        '    role := roles[_]',
        '    perms := role_permissions[role]',
        '    perm := perms[_]',
        '    _matches_permission(perm, input.action)',
        '}',
        '',
        '_matches_permission(perm, action) if {',
        '    perm == "*"',
        '}',
        '',
        '_matches_permission(perm, action) if {',
        '    perm == action',
        '}',
        '',
        '_matches_permission(perm, action) if {',
        '    endswith(perm, ":*")',
        '    prefix := trim_suffix(perm, "*")',
        '    startswith(action, prefix)',
        '}',
        '',
        '# Deny with reason',
        'deny[reason] if {',
        '    not allow',
        '    reason := sprintf("Principal %v lacks permission %v", [input.principal, input.action])',
        '}',
    ]

    return "\n".join(lines)


# ──────────────────────────────────────────────────────────────────────────────
# Audit logging
# ──────────────────────────────────────────────────────────────────────────────

class AuditLogger:
    """Structured JSON audit log for RBAC events."""

    def __init__(self, log_path: Path = AUDIT_LOG_PATH) -> None:
        self.log_path = log_path

    def log(
        self,
        principal: str,
        action: str,
        resource: str,
        result: bool,
        reason: str,
        metadata: dict | None = None,
    ) -> dict:
        entry = {
            "id": str(uuid.uuid4()),
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "principal": principal,
            "action": action,
            "resource": resource,
            "result": "ALLOW" if result else "DENY",
            "reason": reason,
            "metadata": metadata or {},
        }
        with self.log_path.open("a") as f:
            f.write(json.dumps(entry) + "\n")
        return entry

    def read(
        self,
        since: str | None = None,
        principal: str | None = None,
        action: str | None = None,
        limit: int = 100,
    ) -> list[dict]:
        if not self.log_path.exists():
            return []
        entries = []
        since_dt = None
        if since:
            try:
                since_dt = datetime.datetime.fromisoformat(since.rstrip("Z"))
            except ValueError:
                log.warning("Invalid since datetime: %s", since)

        with self.log_path.open() as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if principal and entry.get("principal") != principal:
                    continue
                if action and entry.get("action") != action:
                    continue
                if since_dt:
                    ts_str = entry.get("timestamp", "").rstrip("Z")
                    try:
                        ts = datetime.datetime.fromisoformat(ts_str)
                        if ts < since_dt:
                            continue
                    except ValueError:
                        pass
                entries.append(entry)

        return entries[-limit:]


# ──────────────────────────────────────────────────────────────────────────────
# Subcommand handlers
# ──────────────────────────────────────────────────────────────────────────────

def cmd_apply(args: argparse.Namespace) -> int:
    try:
        policy = RBACPolicy(args.policy)
    except (FileNotFoundError, ValueError) as e:
        log.error("Policy load error: %s", e)
        return 1

    log.info("Loaded policy: %d roles, %d bindings", len(policy.roles), len(policy.bindings))

    # Generate Rego
    rego = generate_rego(policy)
    rego_path = Path(args.policy).with_suffix(".rego")
    rego_path.write_text(rego)
    log.info("Generated Rego policy: %s", rego_path)

    # Push to OPA if available
    opa = OPAClient(url=args.opa_url)
    policy_id = Path(args.policy).stem.replace("-", "_")
    if opa.put_policy(f"secureforge/{policy_id}", rego):
        log.info("Policy uploaded to OPA at %s", args.opa_url)
    else:
        log.info("OPA not available — policy saved as Rego file only")

    result = {
        "status": "applied",
        "roles": list(policy.roles.keys()),
        "bindings": len(policy.bindings),
        "rego_path": str(rego_path),
        "opa_uploaded": opa.put_policy(f"secureforge/{policy_id}", rego),
    }
    print(json.dumps(result, indent=2))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    policy = RBACPolicy(getattr(args, "policy", None))
    principal = args.principal
    action = args.action
    resource = getattr(args, "resource", "*") or "*"

    # Try OPA first
    opa = OPAClient(url=args.opa_url)
    opa_result = opa.query("secureforge/rbac/allow", {
        "principal": principal,
        "action": action,
        "resource": resource,
    })

    if opa_result.get("available") and "result" in opa_result:
        allowed = opa_result["result"]
        reason = "OPA policy decision"
    else:
        # Fall back to built-in evaluation
        allowed, reason = policy.can(principal, action, resource)

    # Log the check
    audit = AuditLogger()
    entry = audit.log(principal, action, resource, allowed, reason)

    result = {
        "principal": principal,
        "action": action,
        "resource": resource,
        "allowed": allowed,
        "reason": reason,
        "audit_id": entry["id"],
    }
    print(json.dumps(result, indent=2))
    return 0 if allowed else 1


def cmd_audit(args: argparse.Namespace) -> int:
    audit = AuditLogger()
    entries = audit.read(
        since=getattr(args, "since", None),
        principal=getattr(args, "principal", None),
        action=getattr(args, "action_filter", None),
        limit=getattr(args, "limit", 100),
    )

    if args.json:
        print(json.dumps(entries, indent=2))
    else:
        print(f"{'Timestamp':<25} {'Principal':<30} {'Action':<25} {'Resource':<20} Result")
        print("─" * 120)
        for entry in entries:
            print(
                f"{entry['timestamp'][:19]:<25} "
                f"{entry['principal']:<30} "
                f"{entry['action']:<25} "
                f"{entry['resource']:<20} "
                f"{entry['result']}"
            )
        print(f"\nTotal: {len(entries)} entries")
    return 0


def cmd_list_roles(args: argparse.Namespace) -> int:
    policy = RBACPolicy(getattr(args, "policy", None))
    if args.json:
        print(json.dumps(policy.roles, indent=2))
    else:
        for role_name, role_data in policy.roles.items():
            print(f"\nRole: {role_name}")
            print(f"  Description: {role_data.get('description', '')}")
            print(f"  Permissions:")
            for perm in role_data.get("permissions", []):
                print(f"    - {perm}")
    return 0


def cmd_list_policies(args: argparse.Namespace) -> int:
    policy = RBACPolicy(getattr(args, "policy", None))
    if args.json:
        print(json.dumps(policy.policies, indent=2))
    else:
        if not policy.policies:
            print("No explicit policies defined (using role-permission model)")
        for p in policy.policies:
            print(json.dumps(p, indent=2))
    return 0


def cmd_generate_rego(args: argparse.Namespace) -> int:
    try:
        policy = RBACPolicy(args.policy)
    except (FileNotFoundError, ValueError) as e:
        log.error("Policy load error: %s", e)
        return 1
    rego = generate_rego(policy)
    if args.output:
        Path(args.output).write_text(rego)
        log.info("Rego written to %s", args.output)
    else:
        print(rego)
    return 0


# ──────────────────────────────────────────────────────────────────────────────
# Argument parsing
# ──────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forge-rbac",
        description="SecureForge RBAC Policy Manager",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              # Apply policies to OPA
              forge-rbac.py apply --policy policies/rbac/policies.yaml

              # Check if user can build
              forge-rbac.py check --principal alice@example.com --action image:build

              # Check with resource scope
              forge-rbac.py check --principal ci-bot --action image:push --resource registry/secureforge/python3

              # View audit log
              forge-rbac.py audit --since 2026-01-01 --principal alice@example.com

              # List roles
              forge-rbac.py list-roles --policy policies/rbac/roles.yaml

              # Generate OPA Rego from YAML policy
              forge-rbac.py generate-rego --policy policies/rbac/policies.yaml --output secureforge.rego
        """),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--opa-url", default=DEFAULT_OPA_URL, dest="opa_url")
    parser.add_argument("--verbose", "-v", action="store_true")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    # apply
    ap = sub.add_parser("apply", help="Apply RBAC policies from YAML")
    ap.add_argument("--policy", required=True, help="RBAC policy YAML file")
    ap.add_argument("--dry-run", action="store_true")

    # check
    cp = sub.add_parser("check", help="Check if a principal can perform an action")
    cp.add_argument("--principal", required=True, help="Principal (user/service account ID)")
    cp.add_argument("--action", required=True, help="Action to check (e.g., image:build)")
    cp.add_argument("--resource", help="Resource ID (optional)")
    cp.add_argument("--policy", help="RBAC policy YAML file")

    # audit
    aup = sub.add_parser("audit", help="Show RBAC audit log")
    aup.add_argument("--since", help="Filter since datetime (ISO 8601)")
    aup.add_argument("--principal", help="Filter by principal")
    aup.add_argument("--action-filter", dest="action_filter", help="Filter by action")
    aup.add_argument("--limit", type=int, default=100, help="Max entries to show")
    aup.add_argument("--json", action="store_true", help="JSON output")

    # list-roles
    lrp = sub.add_parser("list-roles", help="List all defined roles")
    lrp.add_argument("--policy", help="RBAC policy YAML file")
    lrp.add_argument("--json", action="store_true")

    # list-policies
    lpp = sub.add_parser("list-policies", help="List active policies")
    lpp.add_argument("--policy", help="RBAC policy YAML file")
    lpp.add_argument("--json", action="store_true")

    # generate-rego
    grp = sub.add_parser("generate-rego", help="Generate OPA Rego from YAML policy")
    grp.add_argument("--policy", required=True, help="RBAC policy YAML file")
    grp.add_argument("--output", help="Output .rego file path")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if getattr(args, "verbose", False):
        logging.getLogger().setLevel(logging.DEBUG)

    handlers = {
        "apply": cmd_apply,
        "check": cmd_check,
        "audit": cmd_audit,
        "list-roles": cmd_list_roles,
        "list-policies": cmd_list_policies,
        "generate-rego": cmd_generate_rego,
    }
    handler = handlers.get(args.subcommand)
    if handler:
        return handler(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
