#!/usr/bin/env python3
"""Zero-dependency deterministic PreToolUse dependency guard for AI coding agents.

Auto-detects both Google Antigravity (`toolCall`) and Claude Code (`tool_input`)
hook JSON payloads on stdin and emits the exact native JSON decision on stdout.

Behavior:
  - HARD DENY:
      * Remote shell execution (`curl|wget ... | sh/bash`)
      * Insecure transport (`http://`) or TLS bypass (`--trusted-host`)
      * Python dependency confusion (`--extra-index-url`)
      * Known banned / archived / copyleft / unsound packages
      * Unpinned floating versions (`@latest`, `@*`)
  - GATE (mode via TRUSTED_DEPS_HOOK_MODE):
      * `ask` (default): Prompts user (`force_ask` / `ask`) on any new package
        install command (`npm/pnpm/yarn/bun add|install <pkg>`, `pip/uv/poetry
        install|add <pkg>`, `go get <pkg>`, `cargo add <pkg>`) so unvetted
        dependencies cannot be installed silently.
      * `live`: Runs `skills/library-selection/scripts/audit_package.py --json`
        live on each requested package and DENIES if any package fails hard
        gates (exit 1) or errors (exit 3, fail-closed).
      * `strict`: DENIES all package install commands until explicitly approved.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

CURL_PIPE_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?)\b", re.IGNORECASE)

# Known deprecated, archived, unsound, or non-permissive packages (instant DENY)
BANNED_PACKAGES: dict[str, str] = {
    "moment": "officially legacy/maintenance mode — use native Intl/Temporal or date-fns",
    "request": "deprecated since 2020 — use native fetch or undici",
    "tslint": "deprecated — use ESLint + typescript-eslint",
    "node-sass": "deprecated — use Dart sass",
    "pycrypto": "abandoned with CVEs — use cryptography",
    "nose": "abandoned & broken on modern Python — use pytest",
    "psycopg": "LGPL-3.0-only violates strict permissive-only policy — use asyncpg/pg8000",
    "psycopg2": "LGPL-3.0-only violates strict permissive-only policy — use asyncpg/pg8000",
    "serde_yaml": "archived by maintainer — use yaml_serde or yaml-rust2",
    "serde_yml": "deprecated & unsound (GHSA-hhw4-xg65-fp2x) — use yaml_serde or yaml-rust2",
    "github.com/pkg/errors": "archived repository — use stdlib errors / fmt.Errorf(%w)",
    "github.com/dgrijalva/jwt-go": "archived with CVEs — use github.com/golang-jwt/jwt/v5",
    "gopkg.in/yaml.v3": "upstream go-yaml/yaml archived — use go.yaml.in/yaml/v4 or sigs.k8s.io/yaml",
    "ch.qos.logback:logback-classic": "EPL/LGPL violates strict permissive-only policy — use log4j2 (Apache-2.0)",
}

INSTALL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("npm", re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+(?:install|i|add)\s+(.+)")),
    ("pypi", re.compile(r"\b(?:pip3?|uv\s+pip|uv|poetry)\s+(?:install|add)\s+(.+)")),
    ("go", re.compile(r"\bgo\s+get\s+(.+)")),
    ("crates", re.compile(r"\bcargo\s+add\s+(.+)")),
]


def extract_packages_from_args(ecosystem: str, raw_args: str) -> list[str]:
    """Extract package names from shell install arguments, skipping flags and local paths."""
    # Stop at shell chain operators
    segment = re.split(r"(?:&&|\|\||;|\|)", raw_args, maxsplit=1)[0]
    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    pkgs: list[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in ("-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-e", "--editable", "--registry"):
            skip_next = True
            continue
        if tok.startswith("-") or tok in (".", "./", ".."):
            continue
        if ecosystem == "npm" and tok.startswith(("file:", "link:")):
            continue
        pkgs.append(tok)
    return pkgs


def strip_version_spec(ecosystem: str, pkg_spec: str) -> tuple[str, str | None]:
    if ecosystem == "go":
        if "@" in pkg_spec:
            name, ver = pkg_spec.rsplit("@", 1)
            return name, ver
        return pkg_spec, None
    if ecosystem == "npm":
        # Handle scoped packages like @scope/pkg@1.2.3
        if pkg_spec.startswith("@"):
            idx = pkg_spec.find("@", 1)
            if idx != -1:
                return pkg_spec[:idx], pkg_spec[idx + 1 :]
            return pkg_spec, None
        if "@" in pkg_spec:
            name, ver = pkg_spec.split("@", 1)
            return name, ver
        return pkg_spec, None
    if ecosystem == "pypi":
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?(?:==([^\s;]+))?", pkg_spec)
        if m:
            return m.group(1).lower(), m.group(2)
    if ecosystem == "crates":
        if "@" in pkg_spec:
            name, ver = pkg_spec.split("@", 1)
            return name, ver
    return pkg_spec, None


def run_live_audit(ecosystem: str, package: str, version: str | None) -> tuple[int, str]:
    script = Path(__file__).resolve().parents[1] / "skills" / "library-selection" / "scripts" / "audit_package.py"
    if not script.exists():
        return 3, "audit_package.py not found (fail-closed)"
    cmd = [sys.executable, str(script), "--ecosystem", ecosystem, "--package", package, "--json"]
    if version and version not in ("latest", "*"):
        cmd.extend(["--version", version])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
        return proc.returncode, proc.stdout.strip() or proc.stderr.strip()
    except Exception as exc:  # noqa: BLE001
        return 3, f"audit_package.py execution failed: {exc}"


def evaluate_command(command: str, mode: str) -> tuple[str, str]:
    """Returns (decision: allow|deny|force_ask, reason)."""
    if not command.strip():
        return "allow", ""

    # 1. Hard-block remote shell execution (curl | bash)
    if CURL_PIPE_RE.search(command):
        return "deny", "trusted-deps: Blocked remote script execution (curl/wget | sh). Download pinned artifacts with SHA-256 verification."

    # 2. Hard-block TLS bypass & dependency confusion flags
    if "--trusted-host" in command:
        return "deny", "trusted-deps: Blocked '--trusted-host' (disables TLS verification)."
    if "--extra-index-url" in command:
        return "deny", "trusted-deps: Blocked '--extra-index-url' (Python dependency-confusion risk)."

    # 3. Inspect package installation commands
    for ecosystem, pat in INSTALL_PATTERNS:
        m = pat.search(command)
        if not m:
            continue
        raw_args = m.group(1)
        if "http://" in raw_args.lower():
            return "deny", "trusted-deps: Blocked insecure 'http://' package install URL."
        packages = extract_packages_from_args(ecosystem, raw_args)
        if not packages:
            # Lockfile-only install (e.g., `npm install`, `pip install -r requirements.txt`)
            return "allow", ""

        for spec in packages:
            name, ver = strip_version_spec(ecosystem, spec)
            if ver in ("latest", "*"):
                return "deny", f"trusted-deps: Blocked unpinned floating install '{spec}'. Pin an exact version after vetting."
            lookup = name.lower() if ecosystem != "go" else name
            if lookup in BANNED_PACKAGES:
                return "deny", f"trusted-deps: Blocked banned/legacy package '{name}' ({BANNED_PACKAGES[lookup]})."

        if mode == "live":
            for spec in packages:
                name, ver = strip_version_spec(ecosystem, spec)
                rc, out = run_live_audit(ecosystem, name, ver)
                if rc == 1:
                    return "deny", f"trusted-deps live audit REJECTED '{ecosystem}:{name}'. Run library-selection before installing. Details: {out[:240]}"
                if rc == 3:
                    return "deny", f"trusted-deps live audit FAILED CLOSED (exit 3) for '{ecosystem}:{name}'. Verify manually before installing."
                if rc == 2:
                    return "force_ask", f"trusted-deps live audit flagged REVIEW (exit 2) for '{ecosystem}:{name}'. Confirm before installing."
            return "allow", ""

        if mode == "strict":
            return "deny", f"trusted-deps (strict): Direct install of {packages} blocked until audited via library-selection + dependency-trust."

        return (
            "force_ask",
            f"trusted-deps: Installing {ecosystem} package(s) {packages}. Confirm you ran library-selection, license-compliance, and dependency-trust.",
        )

    return "allow", ""


def emit_antigravity(decision: str, reason: str) -> None:
    payload: dict[str, Any] = {"decision": decision}
    if reason:
        payload["reason"] = reason
    print(json.dumps(payload))


def emit_claude_code(decision: str, reason: str) -> None:
    mapped = "ask" if decision == "force_ask" else decision
    payload: dict[str, Any] = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": mapped,
        }
    }
    if reason:
        payload["hookSpecificOutput"]["permissionDecisionReason"] = reason
    print(json.dumps(payload))


def main() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        emit_antigravity("allow", "")
        return 0
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        emit_antigravity("deny", "trusted-deps: Malformed hook JSON payload on stdin (fail-closed).")
        return 0

    mode = os.environ.get("TRUSTED_DEPS_HOOK_MODE", "ask").strip().lower()
    is_claude = "tool_input" in data or "tool_name" in data

    if is_claude:
        tool_input = data.get("tool_input") or {}
        cmd = str(tool_input.get("command") or "")
        decision, reason = evaluate_command(cmd, mode)
        emit_claude_code(decision, reason)
    else:
        tool_call = data.get("toolCall") or {}
        args = tool_call.get("args") or {}
        cmd = str(args.get("CommandLine") or args.get("command") or "")
        decision, reason = evaluate_command(cmd, mode)
        emit_antigravity(decision, reason)

    return 0


if __name__ == "__main__":
    sys.exit(main())
