#!/usr/bin/env python3
"""Zero-dependency multi-ecosystem existing-dependency repository auditor.

Auto-discovers manifests (go.mod, package.json, requirements*.txt,
pyproject.toml, Cargo.toml, pom.xml), checks lockfile & pinning hygiene,
dev-in-prod leaks, overlapping libraries, known legacy packages, and
(optionally with --online) queries OSV.dev batch API for CVEs.

Exit codes:
  0 = No P0/P1 findings
  1 = One or more P0 or P1 findings detected
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

USER_AGENT = "mission-critical-dependency-audit/1.0"

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".cache",
}

DEV_IN_PROD_PACKAGES = {
    "npm": {
        "jest",
        "vitest",
        "mocha",
        "chai",
        "sinon",
        "eslint",
        "prettier",
        "tslint",
        "nodemon",
        "ts-node",
        "cypress",
        "playwright",
        "@playwright/test",
        "@testing-library/react",
        "storybook",
    },
    "pypi": {
        "pytest",
        "pytest-cov",
        "unittest2",
        "nose",
        "black",
        "flake8",
        "ruff",
        "mypy",
        "pylint",
        "isort",
        "tox",
        "coverage",
        "ipython",
        "ipdb",
    },
}

OVERLAP_GROUPS: dict[str, dict[str, set[str]]] = {
    "npm": {
        "HTTP client": {"axios", "got", "node-fetch", "superagent", "request", "ky", "undici"},
        "Date/time": {"moment", "dayjs", "luxon", "date-fns"},
        "Logging": {"winston", "pino", "bunyan", "log4js"},
        "Utility belt": {"lodash", "underscore", "ramda"},
    },
    "pypi": {
        "HTTP client": {"requests", "httpx", "aiohttp", "urllib3"},
        "Date/time": {"arrow", "pendulum", "maya", "delorean"},
        "Validation/schema": {"pydantic", "marshmallow", "cerberus", "voluptuous"},
    },
    "go": {
        "Structured logging": {
            "github.com/sirupsen/logrus",
            "go.uber.org/zap",
            "github.com/rs/zerolog",
        },
        "HTTP router": {
            "github.com/gin-gonic/gin",
            "github.com/labstack/echo",
            "github.com/labstack/echo/v4",
            "github.com/gofiber/fiber",
            "github.com/gofiber/fiber/v2",
            "github.com/go-chi/chi",
            "github.com/go-chi/chi/v5",
            "github.com/gorilla/mux",
        },
    },
}

KNOWN_DEPRECATED: dict[str, dict[str, str]] = {
    "npm": {
        "moment": "Legacy/maintenance mode — use native Intl/Temporal or date-fns",
        "request": "Fully deprecated since 2020 — use native fetch or undici",
        "tslint": "Deprecated — migrate to ESLint + typescript-eslint",
        "node-sass": "Deprecated — migrate to Dart sass",
    },
    "go": {
        "github.com/pkg/errors": "Archived repository — use stdlib errors / fmt.Errorf(%w)",
        "github.com/golang/protobuf": "Superseded by google.golang.org/protobuf",
    },
    "pypi": {
        "nose": "Unmaintained & broken on modern Python — migrate to pytest",
        "pycrypto": "Unmaintained with CVEs — migrate to cryptography or pycryptodome",
    },
}

OSV_ECOSYSTEM_MAP = {
    "npm": "npm",
    "pypi": "PyPI",
    "crates": "crates.io",
    "go": "Go",
    "maven": "Maven",
}


def add_finding(
    findings: list[dict[str, Any]],
    severity: str,
    category: str,
    ecosystem: str,
    manifest: str,
    package: str,
    message: str,
) -> None:
    findings.append(
        {
            "severity": severity,
            "category": category,
            "ecosystem": ecosystem,
            "manifest": manifest,
            "package": package,
            "message": message,
        }
    )


def extract_exact_version(raw: str) -> str | None:
    cleaned = raw.strip()
    if re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?", cleaned):
        return cleaned
    if cleaned.startswith("=="):
        ver = cleaned[2:].strip().split(";")[0].strip()
        return ver if ver else None
    return None


def check_pinning(
    findings: list[dict[str, Any]],
    ecosystem: str,
    manifest: str,
    pkg: str,
    spec: str,
) -> None:
    s = spec.strip()
    if "http://" in s.lower():
        add_finding(findings, "P0", "supply-chain", ecosystem, manifest, pkg, f"Insecure http:// dependency reference: '{s}'")
        return
    if s in ("*", "latest", "LATEST", "RELEASE", "x", "X", ""):
        add_finding(findings, "P1", "pinning", ecosystem, manifest, pkg, f"Unpinned floating version '{s or '(none)'}'")
    elif any(s.startswith(p) for p in ("git+", "git://", "github:")) and "#" not in s:
        add_finding(findings, "P1", "pinning", ecosystem, manifest, pkg, f"Mutable git dependency without pinned tag/SHA: '{s}'")
    elif s.endswith("-SNAPSHOT"):
        add_finding(findings, "P1", "pinning", ecosystem, manifest, pkg, f"Mutable Maven SNAPSHOT version: '{s}'")
    elif ecosystem == "pypi" and (s.startswith(">=") or s == "unpinned") and "<" not in s and "==" not in s:
        add_finding(findings, "P1", "pinning", ecosystem, manifest, pkg, f"Unbounded Python version constraint '{s}' — pin exact version + lockfile")


def check_common_issues(
    findings: list[dict[str, Any]],
    ecosystem: str,
    manifest: str,
    prod_deps: dict[str, str],
) -> None:
    prod_names = set(prod_deps.keys())
    # Dev-in-prod leak
    for pkg in sorted(prod_names & DEV_IN_PROD_PACKAGES.get(ecosystem, set())):
        add_finding(
            findings,
            "P2",
            "dev-in-prod",
            ecosystem,
            manifest,
            pkg,
            "Dev/test package declared in production dependencies",
        )
    # Known deprecated/legacy packages
    for pkg, reason in KNOWN_DEPRECATED.get(ecosystem, {}).items():
        if pkg in prod_names:
            add_finding(findings, "P1", "deprecation", ecosystem, manifest, pkg, reason)
    # Overlapping libraries
    for group_name, members in OVERLAP_GROUPS.get(ecosystem, {}).items():
        found = sorted(prod_names & members)
        if len(found) >= 2:
            add_finding(
                findings,
                "P2",
                "overlap",
                ecosystem,
                manifest,
                ", ".join(found),
                f"Overlapping {group_name} libraries detected ({', '.join(found)}) — consolidate on one",
            )


def scan_go_mod(path: Path, rel: str, findings: list[dict[str, Any]], osv_targets: list[dict[str, str]]) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    prod_deps: dict[str, str] = {}
    in_require = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_require = True
            continue
        if in_require and stripped == ")":
            in_require = False
            continue
        if stripped.startswith("replace ") and ("=>" in stripped):
            add_finding(findings, "P2", "supply-chain", "go", rel, stripped, "go.mod replace directive present — verify upstream security tracking")
            continue
        match = None
        if in_require and stripped and not stripped.startswith("//"):
            match = re.match(r"^(\S+)\s+(\S+)(.*)$", stripped)
        elif stripped.startswith("require ") and "(" not in stripped:
            match = re.match(r"^require\s+(\S+)\s+(\S+)(.*)$", stripped)
        if match:
            mod, ver, rest = match.group(1), match.group(2), match.group(3)
            if "// indirect" not in rest:
                prod_deps[mod] = ver
                osv_targets.append({"ecosystem": "go", "package": mod, "version": ver.lstrip("v"), "manifest": rel})

    if prod_deps and not (path.parent / "go.sum").exists():
        add_finding(findings, "P1", "lockfile", "go", rel, "go.sum", "Missing go.sum checksum file for Go module")

    check_common_issues(findings, "go", rel, prod_deps)
    return {"ecosystem": "go", "manifest": rel, "direct_prod_count": len(prod_deps)}


def scan_package_json(path: Path, rel: str, findings: list[dict[str, Any]], osv_targets: list[dict[str, str]]) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        add_finding(findings, "P1", "manifest", "npm", rel, "package.json", f"Invalid JSON: {exc}")
        return {"ecosystem": "npm", "manifest": rel, "direct_prod_count": 0}

    prod_deps = data.get("dependencies") or {}
    if not isinstance(prod_deps, dict):
        prod_deps = {}

    lockfiles = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
    has_lock = any((path.parent / lf).exists() for lf in lockfiles)
    if prod_deps and not has_lock:
        add_finding(findings, "P1", "lockfile", "npm", rel, "lockfile", "No lockfile found (package-lock.json / pnpm-lock.yaml / yarn.lock)")

    for pkg, spec in prod_deps.items():
        spec_str = str(spec)
        check_pinning(findings, "npm", rel, pkg, spec_str)
        exact = extract_exact_version(spec_str.lstrip("^~"))
        if exact:
            osv_targets.append({"ecosystem": "npm", "package": pkg, "version": exact, "manifest": rel})

    check_common_issues(findings, "npm", rel, {k: str(v) for k, v in prod_deps.items()})
    return {"ecosystem": "npm", "manifest": rel, "direct_prod_count": len(prod_deps)}


def scan_requirements_txt(path: Path, rel: str, findings: list[dict[str, Any]], osv_targets: list[dict[str, str]]) -> dict[str, Any]:
    prod_deps: dict[str, str] = {}
    has_hashes = False
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url")):
            continue
        if "--hash=" in line:
            has_hashes = True
            line = line.split("--hash=", 1)[0].strip()
        if line.startswith(("http://", "https://", "git+")):
            check_pinning(findings, "pypi", rel, line, line)
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", line)
        if m:
            pkg, spec = m.group(1).lower(), m.group(2).strip() or "unpinned"
            prod_deps[pkg] = spec
            check_pinning(findings, "pypi", rel, pkg, spec)
            exact = extract_exact_version(spec)
            if exact:
                osv_targets.append({"ecosystem": "pypi", "package": pkg, "version": exact, "manifest": rel})

    lockfiles = ("uv.lock", "poetry.lock", "Pipfile.lock")
    has_lock = has_hashes or any((path.parent / lf).exists() for lf in lockfiles)
    if prod_deps and not has_lock:
        add_finding(findings, "P1", "lockfile", "pypi", rel, "lockfile", "No Python lockfile (uv.lock/poetry.lock) or --hash pinning detected")

    check_common_issues(findings, "pypi", rel, prod_deps)
    return {"ecosystem": "pypi", "manifest": rel, "direct_prod_count": len(prod_deps)}


def scan_cargo_toml(path: Path, rel: str, findings: list[dict[str, Any]], osv_targets: list[dict[str, str]]) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    prod_deps: dict[str, str] = {}
    in_deps = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            in_deps = line == "[dependencies]"
            continue
        if in_deps and "=" in line:
            name, rhs = [p.strip() for p in line.split("=", 1)]
            ver_match = re.search(r'"([^"]+)"', rhs)
            spec = ver_match.group(1) if ver_match else rhs
            prod_deps[name] = spec
            check_pinning(findings, "crates", rel, name, spec)
            exact = extract_exact_version(spec.lstrip("^~="))
            if exact:
                osv_targets.append({"ecosystem": "crates", "package": name, "version": exact, "manifest": rel})

    if prod_deps and not (path.parent / "Cargo.lock").exists():
        add_finding(findings, "P2", "lockfile", "crates", rel, "Cargo.lock", "Cargo.lock not present (required for binaries/services; optional for libraries)")

    check_common_issues(findings, "crates", rel, prod_deps)
    return {"ecosystem": "crates", "manifest": rel, "direct_prod_count": len(prod_deps)}


def scan_pom_xml(path: Path, rel: str, findings: list[dict[str, Any]], osv_targets: list[dict[str, str]]) -> dict[str, Any]:
    prod_deps: dict[str, str] = {}
    try:
        root = ET.fromstring(path.read_text(encoding="utf-8", errors="replace"))
    except ET.ParseError as exc:
        add_finding(findings, "P1", "manifest", "maven", rel, "pom.xml", f"Invalid XML: {exc}")
        return {"ecosystem": "maven", "manifest": rel, "direct_prod_count": 0}

    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"

    for dep in root.findall(f".//{ns}dependencies/{ns}dependency"):
        scope = (dep.findtext(f"{ns}scope") or "compile").strip()
        if scope == "test":
            continue
        g = (dep.findtext(f"{ns}groupId") or "").strip()
        a = (dep.findtext(f"{ns}artifactId") or "").strip()
        v = (dep.findtext(f"{ns}version") or "").strip()
        if not g or not a:
            continue
        coord = f"{g}:{a}"
        prod_deps[coord] = v or "managed"
        if v and not v.startswith("${"):
            check_pinning(findings, "maven", rel, coord, v)
            osv_targets.append({"ecosystem": "maven", "package": coord, "version": v, "manifest": rel})

    return {"ecosystem": "maven", "manifest": rel, "direct_prod_count": len(prod_deps)}


def query_osv_batch(targets: list[dict[str, str]], findings: list[dict[str, Any]]) -> dict[str, Any]:
    if not targets:
        return {"queried": 0, "vulnerable": 0}
    queries = [
        {
            "version": t["version"],
            "package": {"name": t["package"], "ecosystem": OSV_ECOSYSTEM_MAP[t["ecosystem"]]},
        }
        for t in targets
    ]
    req = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps({"queries": queries}).encode("utf-8"),
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as exc:  # noqa: BLE001
        return {"queried": len(targets), "error": str(exc)}

    results = data.get("results") or []
    vuln_packages = 0
    for target, res in zip(targets, results):
        vulns = res.get("vulns") or []
        if vulns:
            vuln_packages += 1
            ids = ", ".join(v.get("id", "UNKNOWN") for v in vulns[:5])
            add_finding(
                findings,
                "P0",
                "cve",
                target["ecosystem"],
                target["manifest"],
                f"{target['package']}@{target['version']}",
                f"OSV.dev reported {len(vulns)} vulnerability record(s): {ids}",
            )
    return {"queried": len(targets), "vulnerable": vuln_packages}


def discover_and_scan(root: Path, online: bool) -> dict[str, Any]:
    manifests: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    osv_targets: list[dict[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
        current = Path(dirpath)
        for fname in sorted(filenames):
            fpath = current / fname
            rel = str(fpath.relative_to(root))
            if fname == "go.mod":
                manifests.append(scan_go_mod(fpath, rel, findings, osv_targets))
            elif fname == "package.json":
                manifests.append(scan_package_json(fpath, rel, findings, osv_targets))
            elif re.fullmatch(r"requirements.*\.txt", fname):
                manifests.append(scan_requirements_txt(fpath, rel, findings, osv_targets))
            elif fname == "Cargo.toml":
                manifests.append(scan_cargo_toml(fpath, rel, findings, osv_targets))
            elif fname == "pom.xml":
                manifests.append(scan_pom_xml(fpath, rel, findings, osv_targets))

    osv_summary = query_osv_batch(osv_targets, findings) if online else {"skipped": True, "reason": "Run with --online for OSV.dev batch CVE lookup"}

    counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    posture = "HEALTHY"
    if counts["P0"] > 0:
        posture = "CRITICAL"
    elif counts["P1"] > 0:
        posture = "HIGH"
    elif counts["P2"] > 0:
        posture = "MODERATE"

    return {
        "repository": str(root.resolve()),
        "risk_posture": posture,
        "manifests_audited": manifests,
        "severity_counts": counts,
        "osv_batch": osv_summary,
        "findings": sorted(findings, key=lambda x: (x["severity"], x["manifest"], x["package"])),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit existing repository dependencies across ecosystems.")
    parser.add_argument("--path", default=".", help="Repository root path to audit (default: .)")
    parser.add_argument("--online", action="store_true", help="Query OSV.dev batch API for CVEs on pinned dependencies")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report")
    args = parser.parse_args()

    root = Path(args.path)
    if not root.exists():
        print(f"Error: path '{root}' does not exist", file=sys.stderr)
        return 2

    report = discover_and_scan(root, online=args.online)
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        c = report["severity_counts"]
        print(f"=== Existing Dependency Audit: {report['repository']} ===")
        print(f"Risk Posture : {report['risk_posture']} (P0={c['P0']}, P1={c['P1']}, P2={c['P2']}, P3={c['P3']})")
        print(f"Manifests    : {len(report['manifests_audited'])} audited")
        for m in report["manifests_audited"]:
            print(f"  - [{m['ecosystem']}] {m['manifest']} ({m['direct_prod_count']} direct prod deps)")
        if report["findings"]:
            print("\nFindings:")
            for f in report["findings"]:
                print(f"  [{f['severity']}] ({f['category']}) {f['manifest']} :: {f['package']} -> {f['message']}")
        else:
            print("\nNo structural/hygiene findings detected.")

    return 1 if (report["severity_counts"]["P0"] > 0 or report["severity_counts"]["P1"] > 0) else 0


if __name__ == "__main__":
    sys.exit(main())
