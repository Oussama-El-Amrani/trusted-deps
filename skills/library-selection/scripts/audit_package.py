#!/usr/bin/env python3
"""Zero-dependency mission-critical package audit CLI.

Queries package registries (npm, PyPI, crates.io, Go proxy, Maven Central),
GitHub repository health, deprecation flags, and OSV.dev vulnerabilities.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

USER_AGENT = "mission-critical-library-audit/1.0"
PERMISSIVE_ALLOWLIST = {
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSD-3-Clause-Clear",
    "ISC",
    "0BSD",
    "Unlicense",
    "CC0-1.0",
    "Zlib",
    "BSL-1.0",  # Boost Software License 1.0 (NOT Business Source License)
}

OSV_ECOSYSTEM_MAP = {
    "npm": "npm",
    "pypi": "PyPI",
    "crates": "crates.io",
    "go": "Go",
    "maven": "Maven",
}


def http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 15,
) -> tuple[Any | None, str | None]:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw), None
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)


def extract_github_repo(url: str | None) -> str | None:
    if not url:
        return None
    match = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/|$)", url)
    return match.group(1) if match else None


def fetch_npm(package: str) -> dict[str, Any]:
    encoded = urllib.parse.quote(package, safe="@/")
    data, err = http_json(f"https://registry.npmjs.org/{encoded}")
    if err or not isinstance(data, dict):
        return {"error": err or "invalid npm response"}
    latest = (data.get("dist-tags") or {}).get("latest")
    versions = data.get("versions") or {}
    latest_meta = versions.get(latest, {}) if latest else {}
    repo = latest_meta.get("repository") or data.get("repository")
    repo_url = repo.get("url") if isinstance(repo, dict) else repo
    lic = latest_meta.get("license") or data.get("license")
    if isinstance(lic, dict):
        lic = lic.get("type")
    times = data.get("time") or {}
    scripts = latest_meta.get("scripts") or {}
    install_hooks = [k for k in ("preinstall", "install", "postinstall") if k in scripts]
    return {
        "latest_version": latest,
        "license": lic,
        "deprecated": bool(latest_meta.get("deprecated")),
        "deprecation_message": latest_meta.get("deprecated"),
        "last_release": times.get(latest) if latest else times.get("modified"),
        "direct_dependencies": len(latest_meta.get("dependencies") or {}),
        "maintainers_count": len(data.get("maintainers") or []),
        "install_hooks": install_hooks,
        "repository_url": repo_url,
    }


def fetch_pypi(package: str) -> dict[str, Any]:
    encoded = urllib.parse.quote(package)
    data, err = http_json(f"https://pypi.org/pypi/{encoded}/json")
    if err or not isinstance(data, dict):
        return {"error": err or "invalid PyPI response"}
    info = data.get("info") or {}
    version = info.get("version")
    releases = (data.get("releases") or {}).get(version, []) if version else []
    last_release = releases[0].get("upload_time_iso_8601") if releases else None
    yanked = bool(info.get("yanked")) or (bool(releases) and all(r.get("yanked") for r in releases))
    classifiers = info.get("classifiers") or []
    inactive = any("Development Status :: 7 - Inactive" in c for c in classifiers)
    project_urls = info.get("project_urls") or {}
    repo_url = (
        project_urls.get("Source")
        or project_urls.get("Repository")
        or project_urls.get("Homepage")
        or info.get("home_page")
    )
    lic = info.get("license_expression") or info.get("license")
    if not lic or len(str(lic)) > 80:
        lic_classifiers = [c.split("::")[-1].strip() for c in classifiers if c.startswith("License ::")]
        lic = ", ".join(lic_classifiers) if lic_classifiers else lic
    return {
        "latest_version": version,
        "license": lic,
        "deprecated": yanked or inactive,
        "deprecation_message": info.get("yanked_reason") or ("Development Status :: 7 - Inactive" if inactive else None),
        "last_release": last_release,
        "direct_dependencies": len(info.get("requires_dist") or []),
        "requires_python": info.get("requires_python"),
        "repository_url": repo_url,
    }


def fetch_crates(package: str) -> dict[str, Any]:
    encoded = urllib.parse.quote(package)
    data, err = http_json(f"https://crates.io/api/v1/crates/{encoded}")
    if err or not isinstance(data, dict):
        return {"error": err or "invalid crates.io response"}
    crate = data.get("crate") or {}
    versions = data.get("versions") or []
    latest = versions[0] if versions else {}
    return {
        "latest_version": crate.get("max_stable_version") or crate.get("newest_version"),
        "license": latest.get("license"),
        "deprecated": bool(latest.get("yanked")),
        "deprecation_message": "Latest version yanked" if latest.get("yanked") else None,
        "last_release": latest.get("updated_at") or crate.get("updated_at"),
        "downloads": crate.get("downloads"),
        "repository_url": crate.get("repository"),
    }


def fetch_go(package: str) -> dict[str, Any]:
    encoded = urllib.parse.quote(package, safe="/")
    data, err = http_json(f"https://proxy.golang.org/{encoded}/@latest")
    if err or not isinstance(data, dict):
        return {"error": err or "invalid Go proxy response"}
    repo_url = f"https://{package}" if package.startswith("github.com/") else None
    return {
        "latest_version": data.get("Version"),
        "license": None,  # Populated via GitHub or pkg.go.dev inspection
        "deprecated": False,
        "deprecation_message": None,
        "last_release": data.get("Time"),
        "repository_url": repo_url,
    }


def fetch_maven(package: str) -> dict[str, Any]:
    if ":" not in package:
        return {"error": "Maven package must use groupId:artifactId format"}
    group_id, artifact_id = package.split(":", 1)
    q = urllib.parse.quote(f'g:"{group_id}" AND a:"{artifact_id}"')
    data, err = http_json(f"https://search.maven.org/solrsearch/select?q={q}&rows=1&wt=json")
    if err or not isinstance(data, dict):
        return {"error": err or "invalid Maven Central response"}
    docs = (data.get("response") or {}).get("docs") or []
    if not docs:
        return {"error": f"Artifact {package} not found on Maven Central"}
    doc = docs[0]
    ts = doc.get("timestamp")
    last_release = (
        dt.datetime.fromtimestamp(ts / 1000, tz=dt.timezone.utc).isoformat()
        if isinstance(ts, (int, float))
        else None
    )
    return {
        "latest_version": doc.get("latestVersion"),
        "license": None,  # Inspect published POM for license
        "deprecated": False,
        "deprecation_message": None,
        "last_release": last_release,
        "repository_url": None,
    }


def fetch_github(repo: str) -> dict[str, Any]:
    headers = {}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data, err = http_json(f"https://api.github.com/repos/{repo}", headers=headers)
    if err or not isinstance(data, dict):
        return {"error": err or "invalid GitHub response"}
    lic = data.get("license") or {}
    return {
        "repo": repo,
        "archived": bool(data.get("archived")),
        "disabled": bool(data.get("disabled")),
        "stars": data.get("stargazers_count"),
        "open_issues": data.get("open_issues_count"),
        "pushed_at": data.get("pushed_at"),
        "license_spdx": lic.get("spdx_id"),
        "default_branch": data.get("default_branch"),
    }


def fetch_osv(ecosystem: str, package: str, version: str | None) -> dict[str, Any]:
    osv_eco = OSV_ECOSYSTEM_MAP.get(ecosystem)
    if not osv_eco:
        return {"error": f"Unsupported OSV ecosystem: {ecosystem}"}
    payload: dict[str, Any] = {"package": {"name": package, "ecosystem": osv_eco}}
    if version:
        payload["version"] = version
    data, err = http_json("https://api.osv.dev/v1/query", method="POST", payload=payload)
    if err or not isinstance(data, dict):
        return {"error": err or "invalid OSV response"}
    vulns = data.get("vulns") or []
    summaries = [
        {
            "id": v.get("id"),
            "summary": v.get("summary"),
            "severity": v.get("database_specific", {}).get("severity") or v.get("severity"),
        }
        for v in vulns
    ]
    return {"count": len(summaries), "vulnerabilities": summaries}


def days_since(iso_ts: str | None) -> int | None:
    if not iso_ts:
        return None
    try:
        cleaned = iso_ts.replace("Z", "+00:00")
        parsed = dt.datetime.fromisoformat(cleaned)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return (dt.datetime.now(dt.timezone.utc) - parsed).days
    except ValueError:
        return None


def evaluate_hard_gates(
    registry: dict[str, Any], github: dict[str, Any] | None, osv: dict[str, Any]
) -> dict[str, Any]:
    failures: list[str] = []
    warnings: list[str] = []

    if registry.get("deprecated"):
        failures.append(f"Package flagged deprecated/yanked: {registry.get('deprecation_message')}")

    if github and github.get("archived"):
        failures.append(f"GitHub repository {github.get('repo')} is archived (read-only)")

    license_id = (github or {}).get("license_spdx") or registry.get("license")
    if not license_id or license_id == "NOASSERTION":
        warnings.append("License could not be automatically verified — run check_license.py manually")
    elif license_id not in PERMISSIVE_ALLOWLIST:
        failures.append(f"License '{license_id}' is not in the strict permissive allowlist")

    vuln_count = osv.get("count", 0)
    if vuln_count > 0:
        failures.append(f"OSV.dev reported {vuln_count} vulnerability record(s) for this version")

    release_age = days_since(registry.get("last_release"))
    if release_age is not None and release_age > 540:
        warnings.append(f"Last release was {release_age} days ago (> 18 months); verify maintenance status")

    if registry.get("install_hooks"):
        warnings.append(f"Package defines install hooks {registry['install_hooks']}; inspect before installing")

    verdict = "REJECT" if failures else ("REVIEW" if warnings else "PASS_HARD_GATES")
    return {"verdict": verdict, "failures": failures, "warnings": warnings}


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit a candidate package for mission-critical adoption.")
    parser.add_argument("--ecosystem", required=True, choices=["npm", "pypi", "crates", "go", "maven"])
    parser.add_argument("--package", required=True, help="Package name (use groupId:artifactId for maven)")
    parser.add_argument("--version", help="Specific version to check against OSV.dev (defaults to latest)")
    parser.add_argument("--github", help="Optional GitHub repo override in owner/repo format")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    fetchers = {
        "npm": fetch_npm,
        "pypi": fetch_pypi,
        "crates": fetch_crates,
        "go": fetch_go,
        "maven": fetch_maven,
    }
    registry = fetchers[args.ecosystem](args.package)
    gh_repo = args.github or extract_github_repo(registry.get("repository_url"))
    github = fetch_github(gh_repo) if gh_repo else None
    target_version = args.version or registry.get("latest_version")
    osv = fetch_osv(args.ecosystem, args.package, target_version)
    gates = evaluate_hard_gates(registry, github, osv)

    report = {
        "ecosystem": args.ecosystem,
        "package": args.package,
        "version_audited": target_version,
        "registry": registry,
        "github": github,
        "osv": osv,
        "hard_gates": gates,
    }

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"=== Package Audit: {args.ecosystem}:{args.package} ({target_version or 'unknown'}) ===")
        print(f"Hard-Gate Verdict : {gates['verdict']}")
        if registry.get("error"):
            print(f"Registry Error    : {registry['error']}")
        else:
            print(f"License           : {(github or {}).get('license_spdx') or registry.get('license') or 'UNKNOWN'}")
            print(f"Last Release      : {registry.get('last_release') or 'UNKNOWN'}")
            print(f"Deprecated        : {registry.get('deprecated')}")
        if github and not github.get("error"):
            print(f"GitHub Repo       : {github['repo']} (archived={github['archived']}, stars={github['stars']}, pushed={github['pushed_at']})")
        if osv.get("error"):
            print(f"OSV Error         : {osv['error']}")
        else:
            print(f"OSV Vulns         : {osv.get('count', 0)}")
        for fail in gates["failures"]:
            print(f"  [FAIL] {fail}")
        for warn in gates["warnings"]:
            print(f"  [WARN] {warn}")

    return 1 if gates["verdict"] == "REJECT" else 0


if __name__ == "__main__":
    sys.exit(main())
