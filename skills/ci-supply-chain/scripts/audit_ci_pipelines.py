#!/usr/bin/env python3
"""Zero-dependency CI/CD supply-chain auditor (Fail-Closed).

Scans .github/workflows/*.yml|yaml, .gitlab-ci.yml, and Makefiles for:
  - Unpinned GitHub Actions (must pin full 40-char commit SHA)
  - pull_request_target combined with untrusted PR head checkout
  - Overly broad permissions (write-all) or missing top-level permissions
  - Remote curl/wget piped to sh/bash/python
  - Unpinned docker:// actions or http:// URLs

Exit codes:
  0 = No P0/P1 findings
  1 = One or more P0 or P1 findings detected
  3 = Invalid path / error
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SKIP_DIRS = {".git", "node_modules", "vendor", "target", ".venv", "venv", "__pycache__", "dist", "build"}

USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"#\s]+)['\"]?", re.MULTILINE)
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
CURL_PIPE_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?)\b", re.IGNORECASE)
UNPINNED_CI_INSTALL_RE = re.compile(r"\b(?:pip3?\s+install|npm\s+install\s+-g)\s+(?![-./])([A-Za-z0-9_@/-]+)(?:\s|$)")


def add_finding(findings: list[dict[str, Any]], severity: str, category: str, file_rel: str, target: str, message: str) -> None:
    findings.append(
        {
            "severity": severity,
            "category": category,
            "file": file_rel,
            "target": target,
            "message": message,
        }
    )


def scan_github_workflow(path: Path, rel: str, findings: list[dict[str, Any]]) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")

    if "http://" in text.lower():
        add_finding(findings, "P0", "supply-chain", rel, "http://", "Insecure http:// URL found in workflow")

    if re.search(r"(?m)^\s*permissions:\s*write-all\b", text):
        add_finding(findings, "P0", "permissions", rel, "permissions", "Workflow uses 'permissions: write-all' — enforce least privilege")
    elif not re.search(r"(?m)^permissions:", text):
        add_finding(findings, "P1", "permissions", rel, "permissions", "Missing top-level 'permissions:' block (defaults may grant excessive token scopes)")

    if "pull_request_target" in text and re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)", text):
        add_finding(
            findings,
            "P0",
            "pwn-request",
            rel,
            "pull_request_target",
            "Dangerous pull_request_target combined with untrusted PR head checkout (arbitrary code execution with secrets)",
        )

    for m in USES_RE.finditer(text):
        ref = m.group(1).strip()
        if ref.startswith("./") or ref.startswith(".\\"):
            continue
        if ref.startswith("docker://"):
            if "@sha256:" not in ref:
                add_finding(findings, "P1", "action-pinning", rel, ref, "Docker action not pinned to @sha256: digest")
            continue
        if "@" not in ref:
            add_finding(findings, "P1", "action-pinning", rel, ref, "GitHub Action missing @<40-char-SHA> pin")
            continue
        _, version_part = ref.rsplit("@", 1)
        if not SHA40_RE.fullmatch(version_part):
            add_finding(
                findings,
                "P1",
                "action-pinning",
                rel,
                ref,
                f"Mutable action ref '@{version_part}' — pin to full 40-char commit SHA (prevents tag-hijacking attacks)",
            )

    for m in CURL_PIPE_RE.finditer(text):
        add_finding(findings, "P0", "remote-exec", rel, m.group(0).strip()[:80], "Remote script piped directly into shell (curl/wget | sh)")

    for m in UNPINNED_CI_INSTALL_RE.finditer(text):
        pkg = m.group(1)
        if "==" not in pkg and "@" not in pkg[1:] and pkg not in ("-r", "-e", "."):
            add_finding(findings, "P2", "ci-pinning", rel, pkg, f"Unpinned CI tool installation '{pkg}' — pin exact version")


def scan_generic_ci(path: Path, rel: str, findings: list[dict[str, Any]]) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    if "http://" in text.lower():
        add_finding(findings, "P0", "supply-chain", rel, "http://", f"Insecure http:// URL found in {path.name}")
    for m in CURL_PIPE_RE.finditer(text):
        add_finding(findings, "P0", "remote-exec", rel, m.group(0).strip()[:80], f"Remote script piped directly into shell in {path.name}")


def audit_repo_ci(root: Path) -> dict[str, Any]:
    files_audited: list[str] = []
    findings: list[dict[str, Any]] = []

    workflows_dir = root / ".github" / "workflows"
    if workflows_dir.is_dir():
        for wf in sorted(workflows_dir.iterdir()):
            if wf.is_file() and wf.suffix.lower() in (".yml", ".yaml"):
                rel = str(wf.relative_to(root))
                files_audited.append(rel)
                scan_github_workflow(wf, rel, findings)

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
        current = Path(dirpath)
        for fname in sorted(filenames):
            if fname in (".gitlab-ci.yml", "Makefile", "GNUmakefile"):
                fpath = current / fname
                rel = str(fpath.relative_to(root))
                files_audited.append(rel)
                scan_generic_ci(fpath, rel, findings)

    counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    posture = "CRITICAL" if counts["P0"] else ("HIGH" if counts["P1"] else ("MODERATE" if counts["P2"] else "HEALTHY"))
    return {
        "repository": str(root.resolve()),
        "risk_posture": posture,
        "files_audited": files_audited,
        "severity_counts": counts,
        "findings": sorted(findings, key=lambda x: (x["severity"], x["file"], x["target"])),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit CI/CD workflows and Makefiles for supply-chain risks.")
    parser.add_argument("--path", default=".", help="Repository root path (default: .)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    root = Path(args.path)
    if not root.exists():
        print(f"Error: path '{root}' does not exist", file=sys.stderr)
        return 3

    report = audit_repo_ci(root)
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        c = report["severity_counts"]
        print(f"=== CI/CD Supply-Chain Audit: {report['repository']} ===")
        print(f"Risk Posture  : {report['risk_posture']} (P0={c['P0']}, P1={c['P1']}, P2={c['P2']})")
        print(f"Files Audited : {len(report['files_audited'])}")
        for f in report["findings"]:
            print(f"  [{f['severity']}] ({f['category']}) {f['file']} :: {f['target']} -> {f['message']}")

    return 1 if (report["severity_counts"]["P0"] > 0 or report["severity_counts"]["P1"] > 0) else 0


if __name__ == "__main__":
    sys.exit(main())
