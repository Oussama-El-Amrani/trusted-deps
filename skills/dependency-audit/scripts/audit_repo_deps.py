#!/usr/bin/env python3
"""Zero-dependency multi-ecosystem existing-dependency repository auditor (Fail-Closed).

Auto-discovers manifests:
  - go.mod
  - package.json
  - requirements*.txt
  - pyproject.toml (PEP 621 & Poetry)
  - Cargo.toml (including workspace & target deps via stdlib tomllib)
  - pom.xml (direct dependencies with <properties> resolution)
  - build.gradle / build.gradle.kts

Checks lockfile & pinning hygiene, mutable git refs, dependency confusion
(--extra-index-url), dev-in-prod leaks, overlapping libraries, known legacy
packages, and (with --online) chunked OSV.dev batch CVE lookup.

Exit codes:
  0 = No P0/P1 findings and no scan errors
  1 = One or more P0 or P1 findings detected
  3 = Scan/API error (fail-closed, e.g., --online OSV failure)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+ stdlib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

USER_AGENT = "trusted-deps-dependency-audit/1.0"
OSV_BATCH_CHUNK_SIZE = 500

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

# Only 40-char SHA-1 or 64-char SHA-256 commit hashes are immutable (SemVer git tags can be force-pushed)
IMMUTABLE_GIT_REF_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
PARTIAL_WILDCARD_RE = re.compile(r"(?:^|\.)(?:[xX*])$")
TRUSTED_NPM_HOSTS = ("https://registry.npmjs.org/", "https://npm.pkg.github.com/", "https://registry.yarnpkg.com/")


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
    cleaned = raw.strip().rstrip("\\").strip()
    if re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?", cleaned):
        return cleaned
    if cleaned.startswith("=="):
        ver = cleaned[2:].strip().split(";")[0].strip().rstrip("\\").strip()
        return ver if ver else None
    return None


def is_git_ref_pinned(spec: str) -> bool:
    for sep in ("#", "@"):
        if sep in spec:
            ref = spec.rsplit(sep, 1)[-1].strip()
            if IMMUTABLE_GIT_REF_RE.fullmatch(ref):
                return True
    return False


def check_pinning(
    findings: list[dict[str, Any]],
    ecosystem: str,
    manifest: str,
    pkg: str,
    spec: str,
) -> None:
    s = spec.strip()
    # Unwrap PEP 508 direct URL syntax: "@ https://..." or "@ git+https://..."
    if s.startswith("@"):
        s = s[1:].strip()
    if "http://" in s.lower():
        add_finding(findings, "P0", "supply-chain", ecosystem, manifest, pkg, f"Insecure http:// dependency reference: '{s}'")
        return
    if s in ("*", "latest", "LATEST", "RELEASE", "x", "X", "", "unpinned") or s.endswith("+") or PARTIAL_WILDCARD_RE.search(s):
        add_finding(findings, "P1", "pinning", ecosystem, manifest, pkg, f"Unpinned floating/wildcard version '{s or '(none)'}'")
        return
    if any(s.startswith(p) for p in ("git+", "git://", "github:")):
        if not is_git_ref_pinned(s):
            add_finding(
                findings,
                "P1",
                "pinning",
                ecosystem,
                manifest,
                pkg,
                f"Mutable git dependency (must pin 40/64-char commit SHA; tags/branches are mutable): '{s}'",
            )
        return
    if s.startswith("https://"):
        add_finding(
            findings,
            "P1",
            "supply-chain",
            ecosystem,
            manifest,
            pkg,
            f"Direct external HTTPS URL dependency bypasses registry integrity & OSV checks: '{s}'",
        )
        return
    if s.startswith(("file:", "link:")):
        add_finding(findings, "P2", "supply-chain", ecosystem, manifest, pkg, f"Local path dependency '{s}' — verify reproducibility & SBOM tracking")
        return
    if s.endswith("-SNAPSHOT"):
        add_finding(findings, "P1", "pinning", ecosystem, manifest, pkg, f"Mutable Maven/Gradle SNAPSHOT version: '{s}'")
        return
    if s.startswith(">=") and "<" not in s and "==" not in s:
        add_finding(findings, "P1", "pinning", ecosystem, manifest, pkg, f"Unbounded '>=' version constraint '{s}' — pin exact version + lockfile")


def check_common_issues(
    findings: list[dict[str, Any]],
    ecosystem: str,
    manifest: str,
    prod_deps: dict[str, str],
) -> None:
    prod_names = set(prod_deps.keys())
    for pkg in sorted(prod_names & DEV_IN_PROD_PACKAGES.get(ecosystem, set())):
        add_finding(findings, "P2", "dev-in-prod", ecosystem, manifest, pkg, "Dev/test package declared in production dependencies")
    for pkg, reason in KNOWN_DEPRECATED.get(ecosystem, {}).items():
        if pkg in prod_names:
            add_finding(findings, "P1", "deprecation", ecosystem, manifest, pkg, reason)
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
    in_replace = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_require = True
            continue
        if stripped.startswith("replace ("):
            in_replace = True
            continue
        if stripped == ")":
            in_require = False
            in_replace = False
            continue
        if in_replace and stripped and not stripped.startswith("//") and "=>" in stripped:
            add_finding(findings, "P2", "supply-chain", "go", rel, stripped, "go.mod replace directive — verify upstream security tracking")
            continue
        if stripped.startswith("replace ") and "=>" in stripped:
            add_finding(findings, "P2", "supply-chain", "go", rel, stripped, "go.mod replace directive — verify upstream security tracking")
            continue

        match = None
        if in_require and stripped and not stripped.startswith("//"):
            match = re.match(r"^(\S+)\s+(\S+)(.*)$", stripped)
        elif stripped.startswith("require ") and "(" not in stripped:
            match = re.match(r"^require\s+(\S+)\s+(\S+)(.*)$", stripped)
        if match:
            mod, ver, rest = match.group(1), match.group(2), match.group(3)
            # Include both direct and indirect Go deps in OSV batch CVE scan
            osv_targets.append({"ecosystem": "go", "package": mod, "version": ver.lstrip("v"), "manifest": rel})
            if "// indirect" not in rest:
                prod_deps[mod] = ver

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
    raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    # Join backslash-continued lines (e.g., pip-compile --generate-hashes)
    joined_lines: list[str] = []
    buf = ""
    for rl in raw_lines:
        stripped = rl.split("#", 1)[0].strip()
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            joined_lines.append((buf + stripped).strip())
            buf = ""
    if buf:
        joined_lines.append(buf.strip())

    prod_deps: dict[str, str] = {}
    hashed_dep_count = 0
    for line in joined_lines:
        if not line:
            continue
        if line.startswith("--trusted-host"):
            add_finding(findings, "P0", "supply-chain", "pypi", rel, line, "Python --trusted-host disables TLS verification (MITM risk)")
            continue
        if line.startswith("--extra-index-url"):
            add_finding(
                findings,
                "P1",
                "supply-chain",
                "pypi",
                rel,
                line,
                "Python --extra-index-url creates dependency-confusion risk — use a single controlled index",
            )
            continue
        if line.startswith(("-i", "--index-url")):
            if "http://" in line.lower():
                add_finding(findings, "P0", "supply-chain", "pypi", rel, line, "Insecure http:// Python package index URL")
            continue
        if line.startswith(("-r", "--requirement", "-c", "--constraint")):
            continue
        line_has_hash = "--hash=" in line
        if line_has_hash:
            line = line.split("--hash=", 1)[0].strip()
        if line.startswith(("http://", "https://", "git+")):
            check_pinning(findings, "pypi", rel, line, line)
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", line)
        if m:
            pkg, spec = m.group(1).lower(), m.group(2).strip() or "unpinned"
            prod_deps[pkg] = spec
            if line_has_hash:
                hashed_dep_count += 1
            check_pinning(findings, "pypi", rel, pkg, spec)
            exact = extract_exact_version(spec)
            if exact:
                osv_targets.append({"ecosystem": "pypi", "package": pkg, "version": exact, "manifest": rel})

    lockfiles = ("uv.lock", "poetry.lock", "Pipfile.lock")
    all_hashed = bool(prod_deps) and hashed_dep_count == len(prod_deps)
    has_lock = all_hashed or any((path.parent / lf).exists() for lf in lockfiles)
    if prod_deps and not has_lock:
        add_finding(findings, "P1", "lockfile", "pypi", rel, "lockfile", "No Python lockfile (uv.lock/poetry.lock) and not all requirements have --hash pinning")

    check_common_issues(findings, "pypi", rel, prod_deps)
    return {"ecosystem": "pypi", "manifest": rel, "direct_prod_count": len(prod_deps)}


def scan_pyproject_toml(path: Path, rel: str, findings: list[dict[str, Any]], osv_targets: list[dict[str, str]]) -> dict[str, Any]:
    prod_deps: dict[str, str] = {}
    if tomllib is None:
        add_finding(findings, "P2", "manifest", "pypi", rel, "pyproject.toml", "Python < 3.11 without tomllib — inspect pyproject.toml manually")
        return {"ecosystem": "pypi", "manifest": rel, "direct_prod_count": 0}
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception as exc:  # noqa: BLE001
        add_finding(findings, "P1", "manifest", "pypi", rel, "pyproject.toml", f"Invalid TOML: {exc}")
        return {"ecosystem": "pypi", "manifest": rel, "direct_prod_count": 0}

    # PEP 621 [project].dependencies
    for entry in (data.get("project") or {}).get("dependencies") or []:
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", str(entry).strip())
        if m:
            pkg, spec = m.group(1).lower(), m.group(2).strip() or "unpinned"
            prod_deps[pkg] = spec
            check_pinning(findings, "pypi", rel, pkg, spec)
            exact = extract_exact_version(spec)
            if exact:
                osv_targets.append({"ecosystem": "pypi", "package": pkg, "version": exact, "manifest": rel})

    # Poetry [tool.poetry.dependencies]
    poetry_deps = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    for pkg_raw, val in poetry_deps.items():
        if pkg_raw.lower() == "python":
            continue
        pkg = pkg_raw.lower()
        if isinstance(val, str):
            spec = val
        elif isinstance(val, dict):
            if "git" in val:
                git_url = str(val["git"])
                ref = val.get("rev") or val.get("tag") or val.get("branch") or ""
                spec = f"git+{git_url}" + (f"#{ref}" if ref else "")
            elif "url" in val:
                spec = str(val["url"])
            elif "path" in val and "version" not in val:
                spec = f"file:{val['path']}"
            else:
                spec = str(val.get("version") or "unpinned")
        else:
            spec = "unpinned"
        prod_deps[pkg] = spec
        check_pinning(findings, "pypi", rel, pkg, spec)
        exact = extract_exact_version(spec.lstrip("^~"))
        if exact:
            osv_targets.append({"ecosystem": "pypi", "package": pkg, "version": exact, "manifest": rel})

    lockfiles = ("uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock")
    if prod_deps and not any((path.parent / lf).exists() for lf in lockfiles):
        add_finding(findings, "P1", "lockfile", "pypi", rel, "lockfile", "No Python lockfile (uv.lock / poetry.lock / pdm.lock) found for pyproject.toml")

    check_common_issues(findings, "pypi", rel, prod_deps)
    return {"ecosystem": "pypi", "manifest": rel, "direct_prod_count": len(prod_deps)}


def scan_cargo_toml(path: Path, rel: str, findings: list[dict[str, Any]], osv_targets: list[dict[str, str]]) -> dict[str, Any]:
    prod_deps: dict[str, str] = {}
    raw_text = path.read_text(encoding="utf-8", errors="replace")

    if tomllib is not None:
        try:
            data = tomllib.loads(raw_text)
        except Exception as exc:  # noqa: BLE001
            add_finding(findings, "P1", "manifest", "crates", rel, "Cargo.toml", f"Invalid TOML: {exc}")
            return {"ecosystem": "crates", "manifest": rel, "direct_prod_count": 0}

        dep_tables: list[dict[str, Any]] = []
        if isinstance(data.get("dependencies"), dict):
            dep_tables.append(data["dependencies"])
        if isinstance((data.get("workspace") or {}).get("dependencies"), dict):
            dep_tables.append(data["workspace"]["dependencies"])
        for target_cfg in (data.get("target") or {}).values():
            if isinstance(target_cfg, dict) and isinstance(target_cfg.get("dependencies"), dict):
                dep_tables.append(target_cfg["dependencies"])

        for table in dep_tables:
            for name, cfg in table.items():
                if isinstance(cfg, str):
                    spec = cfg
                elif isinstance(cfg, dict):
                    if "git" in cfg:
                        git_url = str(cfg["git"])
                        ref = cfg.get("rev") or cfg.get("tag") or cfg.get("branch") or ""
                        spec = f"git+{git_url}" + (f"#{ref}" if ref else "")
                    elif "path" in cfg and "version" not in cfg:
                        spec = f"file:{cfg['path']}"
                    else:
                        spec = str(cfg.get("version") or "")
                else:
                    spec = ""
                prod_deps[name] = spec
                if spec:
                    check_pinning(findings, "crates", rel, name, spec)
                    exact = extract_exact_version(spec.lstrip("^~="))
                    if exact:
                        osv_targets.append({"ecosystem": "crates", "package": name, "version": exact, "manifest": rel})
    else:
        add_finding(findings, "P2", "manifest", "crates", rel, "Cargo.toml", "Python < 3.11 without tomllib — inspect Cargo.toml manually")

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

    ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
    props: dict[str, str] = {}
    props_el = root.find(f"{ns}properties")
    if props_el is not None:
        for child in props_el:
            key = child.tag[len(ns):] if child.tag.startswith(ns) else child.tag
            if child.text:
                props[key] = child.text.strip()

    # Check for insecure http:// Maven repositories
    for repo_url_el in root.findall(f".//{ns}repositories/{ns}repository/{ns}url"):
        if repo_url_el.text and "http://" in repo_url_el.text.lower():
            add_finding(findings, "P0", "supply-chain", "maven", rel, repo_url_el.text.strip(), "Insecure http:// Maven repository URL in pom.xml")

    # Only scan direct <project>/<dependencies>, NOT <dependencyManagement>
    deps_el = root.find(f"{ns}dependencies")
    if deps_el is not None:
        for dep in deps_el.findall(f"{ns}dependency"):
            scope = (dep.findtext(f"{ns}scope") or "compile").strip()
            if scope == "test":
                continue
            g = (dep.findtext(f"{ns}groupId") or "").strip()
            a = (dep.findtext(f"{ns}artifactId") or "").strip()
            v = (dep.findtext(f"{ns}version") or "").strip()
            if v.startswith("${") and v.endswith("}"):
                v = props.get(v[2:-1], v)
            if not g or not a:
                continue
            coord = f"{g}:{a}"
            prod_deps[coord] = v or "managed"
            if v and not v.startswith("${"):
                check_pinning(findings, "maven", rel, coord, v)
                osv_targets.append({"ecosystem": "maven", "package": coord, "version": v, "manifest": rel})

    return {"ecosystem": "maven", "manifest": rel, "direct_prod_count": len(prod_deps)}


def scan_gradle(path: Path, rel: str, findings: list[dict[str, Any]], osv_targets: list[dict[str, str]]) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    prod_deps: dict[str, str] = {}
    if "http://" in text.lower():
        add_finding(findings, "P0", "supply-chain", "maven", rel, "repositories", "Insecure http:// URL detected in Gradle build file")
    pattern = re.compile(
        r"""\b(?:implementation|api|runtimeOnly|compileOnly)\s*\(?\s*['"]([^'":]+:[^'":]+:[^'"]+)['"]\s*\)?"""
    )
    for m in pattern.finditer(text):
        parts = m.group(1).split(":")
        if len(parts) >= 3:
            coord = f"{parts[0]}:{parts[1]}"
            ver = parts[2].strip()
            prod_deps[coord] = ver
            if not ver.startswith("$"):
                check_pinning(findings, "maven", rel, coord, ver)
                if not ver.endswith("+") and not ver.endswith("-SNAPSHOT"):
                    osv_targets.append({"ecosystem": "maven", "package": coord, "version": ver, "manifest": rel})

    return {"ecosystem": "maven", "manifest": rel, "direct_prod_count": len(prod_deps)}


def scan_package_lock(path: Path, rel: str, findings: list[dict[str, Any]], osv_targets: list[dict[str, str]]) -> dict[str, Any]:
    """Audit package-lock.json for tampered tarball URLs, missing integrity hashes, and install scripts."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        add_finding(findings, "P1", "lockfile", "npm", rel, "package-lock.json", f"Invalid lockfile JSON: {exc}")
        return {"ecosystem": "npm", "manifest": rel, "direct_prod_count": 0}

    packages = data.get("packages") or {}
    checked = 0
    install_script_pkgs: list[str] = []
    for pkg_path, meta in packages.items():
        if not pkg_path or not isinstance(meta, dict) or meta.get("dev") or meta.get("link"):
            continue
        checked += 1
        name = meta.get("name") or pkg_path.rsplit("node_modules/", 1)[-1]
        ver = meta.get("version")
        resolved = meta.get("resolved")
        integrity = meta.get("integrity")
        if resolved:
            if "http://" in str(resolved).lower():
                add_finding(findings, "P0", "lockfile-tampering", "npm", rel, name, f"Insecure http:// resolved tarball in lockfile: {resolved}")
            elif not any(str(resolved).startswith(host) for host in TRUSTED_NPM_HOSTS):
                add_finding(findings, "P1", "lockfile-tampering", "npm", rel, name, f"Non-standard tarball host in lockfile: {resolved}")
        if resolved and not integrity:
            add_finding(findings, "P1", "lockfile-tampering", "npm", rel, name, "Missing cryptographic integrity hash in package-lock.json")
        if meta.get("hasInstallScript"):
            install_script_pkgs.append(f"{name}@{ver}" if ver else name)
        if ver:
            osv_targets.append({"ecosystem": "npm", "package": name, "version": str(ver), "manifest": rel})

    if install_script_pkgs:
        sample = ", ".join(install_script_pkgs[:5]) + ("..." if len(install_script_pkgs) > 5 else "")
        add_finding(
            findings,
            "P2",
            "supply-chain",
            "npm",
            rel,
            f"{len(install_script_pkgs)} package(s)",
            f"Production lockfile contains packages with install scripts ({sample}) — enforce ignore-scripts=true",
        )
    return {"ecosystem": "npm", "manifest": rel, "direct_prod_count": checked}


def scan_registry_config(path: Path, rel: str, findings: list[dict[str, Any]]) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    fname = path.name.lower()
    if fname == ".npmrc":
        if "http://" in text.lower():
            add_finding(findings, "P0", "supply-chain", "npm", rel, ".npmrc", "Insecure http:// registry URL in .npmrc")
        if not re.search(r"(?im)^\s*ignore-scripts\s*=\s*true\b", text):
            add_finding(findings, "P2", "supply-chain", "npm", rel, ".npmrc", "Consider setting 'ignore-scripts=true' in .npmrc to block install-time code execution")
    elif fname in ("pip.conf", "pip.ini", "uv.toml"):
        if re.search(r"(?i)trusted-host", text):
            add_finding(findings, "P0", "supply-chain", "pypi", rel, fname, f"trusted-host in {fname} disables TLS verification")
        if re.search(r"(?i)extra-index-url", text):
            add_finding(findings, "P1", "supply-chain", "pypi", rel, fname, f"extra-index-url in {fname} creates dependency-confusion risk")


def query_osv_batch(targets: list[dict[str, str]], findings: list[dict[str, Any]]) -> dict[str, Any]:
    if not targets:
        return {"queried": 0, "vulnerable": 0}
    vuln_packages = 0
    errors: list[str] = []

    for i in range(0, len(targets), OSV_BATCH_CHUNK_SIZE):
        chunk = targets[i : i + OSV_BATCH_CHUNK_SIZE]
        queries = [
            {
                "version": t["version"],
                "package": {"name": t["package"], "ecosystem": OSV_ECOSYSTEM_MAP[t["ecosystem"]]},
            }
            for t in chunk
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
            errors.append(f"Chunk {i // OSV_BATCH_CHUNK_SIZE + 1}: {exc}")
            continue

        results = data.get("results") or []
        if len(results) != len(chunk):
            errors.append(f"Chunk {i // OSV_BATCH_CHUNK_SIZE + 1}: OSV returned {len(results)} results for {len(chunk)} queries")
            continue
        for target, res in zip(chunk, results):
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

    summary: dict[str, Any] = {"queried": len(targets), "vulnerable": vuln_packages}
    if errors:
        summary["errors"] = errors
    return summary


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
            elif fname == "package-lock.json":
                manifests.append(scan_package_lock(fpath, rel, findings, osv_targets))
            elif fname.lower() in (".npmrc", "pip.conf", "pip.ini", "uv.toml"):
                scan_registry_config(fpath, rel, findings)
            elif re.fullmatch(r"requirements.*\.txt", fname):
                manifests.append(scan_requirements_txt(fpath, rel, findings, osv_targets))
            elif fname == "pyproject.toml":
                manifests.append(scan_pyproject_toml(fpath, rel, findings, osv_targets))
            elif fname == "Cargo.toml":
                manifests.append(scan_cargo_toml(fpath, rel, findings, osv_targets))
            elif fname == "pom.xml":
                manifests.append(scan_pom_xml(fpath, rel, findings, osv_targets))
            elif fname in ("build.gradle", "build.gradle.kts"):
                manifests.append(scan_gradle(fpath, rel, findings, osv_targets))

    osv_summary = (
        query_osv_batch(osv_targets, findings)
        if online
        else {"skipped": True, "reason": "Run with --online for OSV.dev batch CVE lookup"}
    )

    counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    scan_errors = osv_summary.get("errors") or []
    if counts["P0"] > 0:
        posture = "CRITICAL"
    elif scan_errors:
        posture = "ERROR"
    elif counts["P1"] > 0:
        posture = "HIGH"
    elif counts["P2"] > 0:
        posture = "MODERATE"
    else:
        posture = "HEALTHY"

    return {
        "repository": str(root.resolve()),
        "risk_posture": posture,
        "manifests_audited": manifests,
        "severity_counts": counts,
        "osv_batch": osv_summary,
        "scan_errors": scan_errors,
        "findings": sorted(findings, key=lambda x: (x["severity"], x["manifest"], x["package"])),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit existing repository dependencies across ecosystems (fail-closed).")
    parser.add_argument("--path", default=".", help="Repository root path to audit (default: .)")
    parser.add_argument("--online", action="store_true", help="Query OSV.dev batch API for CVEs on pinned dependencies")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report")
    args = parser.parse_args()

    root = Path(args.path)
    if not root.exists():
        print(f"Error: path '{root}' does not exist", file=sys.stderr)
        return 3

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
        if report["scan_errors"]:
            print("\nScan Errors (Fail-Closed):")
            for err in report["scan_errors"]:
                print(f"  [ERROR] {err}")
        if report["findings"]:
            print("\nFindings:")
            for f in report["findings"]:
                print(f"  [{f['severity']}] ({f['category']}) {f['manifest']} :: {f['package']} -> {f['message']}")
        elif not report["scan_errors"]:
            print("\nNo structural/hygiene findings detected.")

    if report["severity_counts"]["P0"] > 0 or report["severity_counts"]["P1"] > 0:
        return 1
    if report["scan_errors"]:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
