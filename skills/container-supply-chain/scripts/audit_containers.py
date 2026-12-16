#!/usr/bin/env python3
"""Zero-dependency Dockerfile & docker-compose supply-chain auditor (Fail-Closed).

Scans Dockerfile*, Containerfile*, and docker-compose*.yml|yaml for:
  - Missing @sha256: immutable digest pinning on FROM / image:
  - :latest or floating/untagged base images
  - Known EOL base OS/runtime tags
  - Remote curl/wget piped to sh/bash and ADD http(s)://
  - Missing non-root USER in final Dockerfile stage
  - privileged: true in docker-compose files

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

DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
CURL_PIPE_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?)\b", re.IGNORECASE)
EOL_PATTERNS = (
    re.compile(r"(?:^|/)ubuntu:(?:14\.04|16\.04|18\.04|20\.04|xenial|bionic|focal)\b", re.IGNORECASE),
    re.compile(r"(?:^|/)debian:(?:8|9|10|jessie|stretch|buster)\b", re.IGNORECASE),
    re.compile(r"(?:^|/)alpine:(?:3\.[0-9]|3\.1[0-7])\b", re.IGNORECASE),
    re.compile(r"(?:^|/)node:(?:12|14|16|18|19|21)(?:[.-]|$)", re.IGNORECASE),
    re.compile(r"(?:^|/)python:(?:2\.|3\.[5-9](?:[.-]|$))", re.IGNORECASE),
    re.compile(r"(?:^|/)golang:(?:1\.1\d|1\.2[01])(?:[.-]|$)", re.IGNORECASE),
)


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


def audit_image_ref(findings: list[dict[str, Any]], file_rel: str, image_ref: str) -> None:
    ref = image_ref.strip().strip("'\"")
    if not ref or ref.lower() == "scratch" or ref.startswith("$"):
        return
    base_without_digest = ref.split("@", 1)[0]
    for eol_re in EOL_PATTERNS:
        if eol_re.search(base_without_digest):
            add_finding(findings, "P1", "eol-base-image", file_rel, ref, f"EOL base image tag detected: '{ref}'")
            break
    if base_without_digest.endswith(":latest") or ":" not in base_without_digest.rsplit("/", 1)[-1]:
        add_finding(findings, "P1", "image-pinning", file_rel, ref, f"Floating ':latest' or untagged image: '{ref}'")
    if not DIGEST_RE.search(ref):
        add_finding(
            findings,
            "P1",
            "image-pinning",
            file_rel,
            ref,
            f"Container image not pinned to immutable @sha256: digest: '{ref}'",
        )


def scan_dockerfile(path: Path, rel: str, findings: list[dict[str, Any]]) -> None:
    raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    # Join backslash-continued Dockerfile instructions
    instructions: list[str] = []
    buf = ""
    for rl in raw_lines:
        stripped = rl.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            instructions.append((buf + stripped).strip())
            buf = ""
    if buf:
        instructions.append(buf.strip())

    stage_aliases: set[str] = set()
    final_stage_user: str | None = None
    final_stage_is_distroless_nonroot = False

    for inst in instructions:
        upper = inst.upper()
        if upper.startswith("FROM "):
            # Reset per-stage USER tracking for the final stage
            final_stage_user = None
            final_stage_is_distroless_nonroot = False
            tokens = inst.split()[1:]
            tokens = [t for t in tokens if not t.startswith("--")]
            if not tokens:
                continue
            image_ref = tokens[0]
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stage_aliases.add(tokens[2].lower())
            if image_ref.lower() in stage_aliases:
                continue
            if "nonroot" in image_ref.lower():
                final_stage_is_distroless_nonroot = True
            audit_image_ref(findings, rel, image_ref)
        elif upper.startswith("ADD "):
            if re.search(r"https?://", inst, re.IGNORECASE):
                add_finding(findings, "P0", "remote-fetch", rel, inst[:80], "Dockerfile ADD with remote URL bypasses checksum verification")
        elif upper.startswith("RUN "):
            if "http://" in inst.lower():
                add_finding(findings, "P0", "supply-chain", rel, inst[:80], "Insecure http:// URL in Dockerfile RUN instruction")
            for m in CURL_PIPE_RE.finditer(inst):
                add_finding(findings, "P0", "remote-exec", rel, m.group(0).strip()[:80], "Remote script piped directly into shell in Dockerfile RUN")
            for m in re.finditer(r"\b(?:pip3?\s+install|npm\s+install\s+-g)\s+(?![-./])([A-Za-z0-9_@/-]+)", inst):
                pkg = m.group(1)
                if "==" not in pkg and "@" not in pkg[1:] and pkg not in ("-r", "-e", "."):
                    add_finding(findings, "P2", "layer-pinning", rel, pkg, f"Unpinned package '{pkg}' installed in Dockerfile RUN layer")
        elif upper.startswith("USER "):
            parts = inst.split(None, 1)
            if len(parts) == 2:
                final_stage_user = parts[1].strip()

    if final_stage_user is None and not final_stage_is_distroless_nonroot:
        add_finding(findings, "P1", "root-container", rel, "USER", "No non-root USER instruction in final Dockerfile stage (runs as root)")
    elif final_stage_user and final_stage_user.split(":")[0].lower() in ("root", "0"):
        add_finding(findings, "P1", "root-container", rel, f"USER {final_stage_user}", "Final Dockerfile stage explicitly runs as root")


def scan_compose(path: Path, rel: str, findings: list[dict[str, Any]]) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    if re.search(r"(?m)^\s*privileged:\s*true\b", text):
        add_finding(findings, "P0", "privileged-container", rel, "privileged: true", "Container runs with 'privileged: true' in compose file")
    for m in re.finditer(r"(?m)^\s*image:\s*['\"]?([^'\"#\s]+)['\"]?", text):
        audit_image_ref(findings, rel, m.group(1))


def audit_repo_containers(root: Path) -> dict[str, Any]:
    files_audited: list[str] = []
    findings: list[dict[str, Any]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
        current = Path(dirpath)
        for fname in sorted(filenames):
            fpath = current / fname
            rel = str(fpath.relative_to(root))
            lower = fname.lower()
            if lower.startswith(("dockerfile", "containerfile")):
                files_audited.append(rel)
                scan_dockerfile(fpath, rel, findings)
            elif re.fullmatch(r"(?:docker-)?compose.*\.ya?ml", lower):
                files_audited.append(rel)
                scan_compose(fpath, rel, findings)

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
    parser = argparse.ArgumentParser(description="Audit Dockerfiles and docker-compose files for container supply-chain risks.")
    parser.add_argument("--path", default=".", help="Repository root path (default: .)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    root = Path(args.path)
    if not root.exists():
        print(f"Error: path '{root}' does not exist", file=sys.stderr)
        return 3

    report = audit_repo_containers(root)
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        c = report["severity_counts"]
        print(f"=== Container Supply-Chain Audit: {report['repository']} ===")
        print(f"Risk Posture  : {report['risk_posture']} (P0={c['P0']}, P1={c['P1']}, P2={c['P2']})")
        print(f"Files Audited : {len(report['files_audited'])}")
        for f in report["findings"]:
            print(f"  [{f['severity']}] ({f['category']}) {f['file']} :: {f['target']} -> {f['message']}")

    return 1 if (report["severity_counts"]["P0"] > 0 or report["severity_counts"]["P1"] > 0) else 0


if __name__ == "__main__":
    sys.exit(main())
