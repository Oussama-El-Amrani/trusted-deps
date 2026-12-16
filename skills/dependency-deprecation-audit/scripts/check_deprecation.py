#!/usr/bin/env python3
"""Zero-dependency deprecation, archival, and maintenance staleness checker.

Exit codes:
  0 = HEALTHY
  1 = DEPRECATED or CRITICAL_EOL
  2 = STALE_REVIEW (manual check required)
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

USER_AGENT = "mission-critical-deprecation-audit/1.0"


def http_json(url: str, *, headers: dict[str, str] | None = None, timeout: int = 15) -> tuple[Any | None, str | None]:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace")), None
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)


def extract_github_repo(url: str | None) -> str | None:
    if not url:
        return None
    match = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/|$)", url)
    return match.group(1) if match else None


def days_since(iso_ts: str | None) -> int | None:
    if not iso_ts:
        return None
    try:
        parsed = dt.datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return (dt.datetime.now(dt.timezone.utc) - parsed).days
    except ValueError:
        return None


def inspect_registry(ecosystem: str, package: str) -> dict[str, Any]:
    if ecosystem == "npm":
        data, err = http_json(f"https://registry.npmjs.org/{urllib.parse.quote(package, safe='@/')}")
        if err or not isinstance(data, dict):
            return {"error": err or "invalid npm response"}
        latest = (data.get("dist-tags") or {}).get("latest")
        meta = (data.get("versions") or {}).get(latest, {}) if latest else {}
        repo = meta.get("repository") or data.get("repository")
        return {
            "latest_version": latest,
            "deprecated": bool(meta.get("deprecated")),
            "reason": meta.get("deprecated"),
            "last_release": (data.get("time") or {}).get(latest),
            "repository_url": repo.get("url") if isinstance(repo, dict) else repo,
        }

    if ecosystem == "pypi":
        data, err = http_json(f"https://pypi.org/pypi/{urllib.parse.quote(package)}/json")
        if err or not isinstance(data, dict):
            return {"error": err or "invalid PyPI response"}
        info = data.get("info") or {}
        version = info.get("version")
        releases = (data.get("releases") or {}).get(version, []) if version else []
        classifiers = info.get("classifiers") or []
        inactive = any("Development Status :: 7 - Inactive" in c for c in classifiers)
        yanked = bool(info.get("yanked")) or (bool(releases) and all(r.get("yanked") for r in releases))
        urls = info.get("project_urls") or {}
        return {
            "latest_version": version,
            "deprecated": yanked or inactive,
            "reason": info.get("yanked_reason") or ("Development Status :: 7 - Inactive" if inactive else None),
            "last_release": releases[0].get("upload_time_iso_8601") if releases else None,
            "repository_url": urls.get("Source") or urls.get("Repository") or info.get("home_page"),
        }

    if ecosystem == "crates":
        data, err = http_json(f"https://crates.io/api/v1/crates/{urllib.parse.quote(package)}")
        if err or not isinstance(data, dict):
            return {"error": err or "invalid crates.io response"}
        crate = data.get("crate") or {}
        versions = data.get("versions") or []
        latest = versions[0] if versions else {}
        return {
            "latest_version": crate.get("max_stable_version") or crate.get("newest_version"),
            "deprecated": bool(latest.get("yanked")),
            "reason": "Latest crate version is yanked" if latest.get("yanked") else None,
            "last_release": latest.get("updated_at") or crate.get("updated_at"),
            "repository_url": crate.get("repository"),
        }

    if ecosystem == "go":
        data, err = http_json(f"https://proxy.golang.org/{urllib.parse.quote(package, safe='/')}/@latest")
        if err or not isinstance(data, dict):
            return {"error": err or "invalid Go proxy response"}
        return {
            "latest_version": data.get("Version"),
            "deprecated": False,
            "reason": None,
            "last_release": data.get("Time"),
            "repository_url": f"https://{package}" if package.startswith("github.com/") else None,
        }

    if ecosystem == "maven":
        if ":" not in package:
            return {"error": "Maven package must use groupId:artifactId format"}
        g, a = package.split(":", 1)
        q = urllib.parse.quote(f'g:"{g}" AND a:"{a}"')
        data, err = http_json(f"https://search.maven.org/solrsearch/select?q={q}&rows=1&wt=json")
        if err or not isinstance(data, dict):
            return {"error": err or "invalid Maven Central response"}
        docs = (data.get("response") or {}).get("docs") or []
        if not docs:
            return {"error": f"Artifact {package} not found"}
        ts = docs[0].get("timestamp")
        last_release = (
            dt.datetime.fromtimestamp(ts / 1000, tz=dt.timezone.utc).isoformat()
            if isinstance(ts, (int, float))
            else None
        )
        return {
            "latest_version": docs[0].get("latestVersion"),
            "deprecated": False,
            "reason": None,
            "last_release": last_release,
            "repository_url": None,
        }

    return {"error": f"Unsupported ecosystem: {ecosystem}"}


def inspect_github(repo: str) -> dict[str, Any]:
    headers = {}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    data, err = http_json(f"https://api.github.com/repos/{repo}", headers=headers)
    if err or not isinstance(data, dict):
        return {"error": err or "invalid GitHub response"}
    return {
        "repo": repo,
        "archived": bool(data.get("archived")),
        "disabled": bool(data.get("disabled")),
        "pushed_at": data.get("pushed_at"),
    }


def classify(registry: dict[str, Any], github: dict[str, Any] | None, stale_days: int) -> tuple[str, list[str]]:
    findings: list[str] = []
    if registry.get("deprecated"):
        findings.append(f"Registry deprecation flag set: {registry.get('reason')}")
    if github and github.get("archived"):
        findings.append(f"GitHub repository {github.get('repo')} is archived (read-only)")
    if github and github.get("disabled"):
        findings.append(f"GitHub repository {github.get('repo')} is disabled")

    if findings:
        return "DEPRECATED", findings

    release_age = days_since(registry.get("last_release"))
    push_age = days_since((github or {}).get("pushed_at"))
    if release_age is not None and release_age > stale_days:
        findings.append(f"Last release was {release_age} days ago (threshold: {stale_days} days)")
    if push_age is not None and push_age > stale_days:
        findings.append(f"Last GitHub push was {push_age} days ago (threshold: {stale_days} days)")

    if findings:
        return "STALE_REVIEW", findings
    return "HEALTHY", ["No explicit deprecation, archival, or staleness flags detected"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Check a package for deprecation, archival, and staleness.")
    parser.add_argument("--ecosystem", required=True, choices=["npm", "pypi", "crates", "go", "maven"])
    parser.add_argument("--package", required=True)
    parser.add_argument("--github", help="Optional GitHub repo override (owner/repo)")
    parser.add_argument("--stale-days", type=int, default=540, help="Days without release/push before STALE_REVIEW (default: 540)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    registry = inspect_registry(args.ecosystem, args.package)
    gh_repo = args.github or extract_github_repo(registry.get("repository_url"))
    github = inspect_github(gh_repo) if gh_repo else None
    status, findings = classify(registry, github, args.stale_days)

    report = {
        "ecosystem": args.ecosystem,
        "package": args.package,
        "status": status,
        "findings": findings,
        "registry": registry,
        "github": github,
    }

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"=== Deprecation Audit: {args.ecosystem}:{args.package} ===")
        print(f"Status       : {status}")
        print(f"Version      : {registry.get('latest_version') or 'UNKNOWN'}")
        print(f"Last Release : {registry.get('last_release') or 'UNKNOWN'}")
        if github and not github.get("error"):
            print(f"GitHub Repo  : {github['repo']} (archived={github['archived']}, pushed={github['pushed_at']})")
        for item in findings:
            print(f"  - {item}")

    if status in ("DEPRECATED", "CRITICAL_EOL"):
        return 1
    if status == "STALE_REVIEW":
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
