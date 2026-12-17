#!/usr/bin/env python3
"""Zero-dependency deprecation, archival, EOL, and maintenance staleness checker (Fail-Closed).

Exit codes:
  0 = HEALTHY
  1 = DEPRECATED or CRITICAL_EOL
  2 = STALE_REVIEW (manual check required)
  3 = ERROR (network/API failure or package not found — fail-closed)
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
import xml.etree.ElementTree as ET
from typing import Any

USER_AGENT = "trusted-deps-deprecation-audit/1.0"

OSV_ECOSYSTEM_MAP = {
    "npm": "npm",
    "pypi": "PyPI",
    "crates": "crates.io",
    "go": "Go",
    "maven": "Maven",
}


def go_proxy_escape(module_path: str) -> str:
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), module_path)


def http_fetch(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 15,
) -> tuple[str | None, str | None]:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace"), None
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)


def http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 15,
) -> tuple[Any | None, str | None]:
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    raw, err = http_fetch(url, method=method, payload=payload, headers=hdrs, timeout=timeout)
    if err or raw is None:
        return None, err
    try:
        return json.loads(raw), None
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON: {exc}"


def extract_github_repo(url: str | None) -> str | None:
    if not url:
        return None
    cleaned = re.split(r"[#?]", url.strip(), maxsplit=1)[0]
    match = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/|$)", cleaned)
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


def inspect_registry(ecosystem: str, package: str, version: str | None = None) -> dict[str, Any]:
    if ecosystem == "npm":
        data, err = http_json(f"https://registry.npmjs.org/{urllib.parse.quote(package, safe='@/')}")
        if err or not isinstance(data, dict):
            return {"error": err or "invalid npm response"}
        versions = data.get("versions") or {}
        target = version or (data.get("dist-tags") or {}).get("latest")
        if target not in versions:
            return {"error": f"Version '{target}' not found for npm package '{package}'"}
        meta = versions.get(target, {})
        repo = meta.get("repository") or data.get("repository")
        return {
            "latest_version": target,
            "deprecated": bool(meta.get("deprecated")),
            "reason": meta.get("deprecated"),
            "last_release": (data.get("time") or {}).get(target),
            "repository_url": repo.get("url") if isinstance(repo, dict) else repo,
        }

    if ecosystem == "pypi":
        url = (
            f"https://pypi.org/pypi/{urllib.parse.quote(package)}/{urllib.parse.quote(version)}/json"
            if version
            else f"https://pypi.org/pypi/{urllib.parse.quote(package)}/json"
        )
        data, err = http_json(url)
        if err or not isinstance(data, dict):
            return {"error": err or "invalid PyPI response"}
        info = data.get("info") or {}
        target = info.get("version")
        releases = (data.get("urls") or []) if version else ((data.get("releases") or {}).get(target, []) if target else [])
        classifiers = info.get("classifiers") or []
        inactive = any("Development Status :: 7 - Inactive" in c for c in classifiers)
        yanked = bool(info.get("yanked")) or (bool(releases) and all(r.get("yanked") for r in releases))
        urls = {k.lower(): v for k, v in (info.get("project_urls") or {}).items()}
        return {
            "latest_version": target,
            "deprecated": yanked or inactive,
            "reason": info.get("yanked_reason") or ("Development Status :: 7 - Inactive" if inactive else None),
            "last_release": releases[0].get("upload_time_iso_8601") if releases else None,
            "repository_url": urls.get("source") or urls.get("repository") or urls.get("homepage") or info.get("home_page"),
        }

    if ecosystem == "crates":
        data, err = http_json(f"https://crates.io/api/v1/crates/{urllib.parse.quote(package)}")
        if err or not isinstance(data, dict):
            return {"error": err or "invalid crates.io response"}
        crate = data.get("crate") or {}
        versions = data.get("versions") or []
        target_ver = version or crate.get("max_stable_version") or crate.get("newest_version")
        matched = next((v for v in versions if v.get("num") == target_ver), None)
        if matched is None:
            return {"error": f"Version '{target_ver}' not found for crate '{package}'"}
        return {
            "latest_version": target_ver,
            "deprecated": bool(matched.get("yanked")),
            "reason": f"Crate version {target_ver} is yanked" if matched.get("yanked") else None,
            "last_release": matched.get("created_at") or crate.get("updated_at"),
            "repository_url": crate.get("repository"),
        }

    if ecosystem == "go":
        escaped = go_proxy_escape(package)
        encoded = urllib.parse.quote(escaped, safe="/!")
        info_url = f"https://proxy.golang.org/{encoded}/@v/{urllib.parse.quote(version)}.info" if version else f"https://proxy.golang.org/{encoded}/@latest"
        data, err = http_json(info_url)
        if err or not isinstance(data, dict):
            return {"error": err or "invalid Go proxy response"}
        resolved_ver = data.get("Version")
        deprecated = False
        reason = None
        if resolved_ver:
            mod_raw, mod_err = http_fetch(f"https://proxy.golang.org/{encoded}/@v/{urllib.parse.quote(resolved_ver)}.mod")
            if mod_raw and not mod_err:
                if re.search(r"(?im)^//\s*Deprecated:", mod_raw):
                    deprecated = True
                    reason = "go.mod contains '// Deprecated:' directive"
                elif re.search(rf"(?m)^\s*retract\s+{re.escape(resolved_ver)}\b", mod_raw):
                    deprecated = True
                    reason = f"Version {resolved_ver} is retracted in go.mod"
        return {
            "latest_version": resolved_ver,
            "deprecated": deprecated,
            "reason": reason,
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
        target_ver = version or docs[0].get("latestVersion")
        ts = docs[0].get("timestamp")
        last_release = (
            dt.datetime.fromtimestamp(ts / 1000, tz=dt.timezone.utc).isoformat()
            if isinstance(ts, (int, float))
            else None
        )
        relocated_to = None
        repo_url = None
        if target_ver:
            pom_url = f"https://repo1.maven.org/maven2/{g.replace('.', '/')}/{a}/{target_ver}/{a}-{target_ver}.pom"
            pom_raw, pom_err = http_fetch(pom_url)
            if pom_err and version:
                return {"error": f"Maven POM for {package}:{target_ver} not found: {pom_err}"}
            if pom_raw and not pom_err:
                try:
                    root = ET.fromstring(pom_raw)
                    ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
                    reloc = root.find(f".//{ns}distributionManagement/{ns}relocation")
                    if reloc is not None:
                        rg = (reloc.findtext(f"{ns}groupId") or g).strip()
                        ra = (reloc.findtext(f"{ns}artifactId") or a).strip()
                        relocated_to = f"{rg}:{ra}"
                    scm_url = root.findtext(f".//{ns}scm/{ns}url")
                    if scm_url:
                        repo_url = scm_url.strip()
                except ET.ParseError:
                    pass
        return {
            "latest_version": target_ver,
            "deprecated": bool(relocated_to),
            "reason": f"Maven artifact relocated to {relocated_to}" if relocated_to else None,
            "last_release": last_release,
            "repository_url": repo_url,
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


def inspect_osv(ecosystem: str, package: str, version: str | None) -> dict[str, Any]:
    osv_eco = OSV_ECOSYSTEM_MAP.get(ecosystem)
    if not osv_eco or not version:
        return {"error": "Cannot query OSV without resolved version"}
    ver = version.lstrip("v") if ecosystem == "go" else version
    data, err = http_json(
        "https://api.osv.dev/v1/query",
        method="POST",
        payload={"package": {"name": package, "ecosystem": osv_eco}, "version": ver},
    )
    if err or not isinstance(data, dict):
        return {"error": err or "invalid OSV response"}
    vulns = data.get("vulns") or []
    return {"count": len(vulns), "ids": [v.get("id") for v in vulns[:5]]}


def classify(
    registry: dict[str, Any],
    github: dict[str, Any] | None,
    osv: dict[str, Any],
    stale_days: int,
) -> tuple[str, list[str]]:
    errors: list[str] = []
    if registry.get("error"):
        errors.append(f"Registry lookup failed: {registry['error']}")
    if github and github.get("error"):
        errors.append(f"GitHub lookup failed: {github['error']}")
    if osv.get("error"):
        errors.append(f"OSV lookup failed: {osv['error']}")

    dep_findings: list[str] = []
    if registry.get("deprecated"):
        dep_findings.append(f"Registry deprecation flag set: {registry.get('reason')}")
    if github and github.get("archived"):
        dep_findings.append(f"GitHub repository {github.get('repo')} is archived (read-only)")
    if github and github.get("disabled"):
        dep_findings.append(f"GitHub repository {github.get('repo')} is disabled")

    vuln_count = osv.get("count", 0)
    if dep_findings:
        if vuln_count > 0:
            dep_findings.append(f"Open OSV vulnerabilities ({vuln_count}): {', '.join(osv.get('ids') or [])}")
            return "CRITICAL_EOL", dep_findings
        return "DEPRECATED", dep_findings

    if errors:
        return "ERROR", errors

    stale_findings: list[str] = []
    release_age = days_since(registry.get("last_release"))
    push_age = days_since((github or {}).get("pushed_at"))
    if release_age is not None and release_age > stale_days:
        stale_findings.append(f"Last release was {release_age} days ago (threshold: {stale_days} days)")
    if push_age is not None and push_age > stale_days:
        stale_findings.append(f"Last GitHub push was {push_age} days ago (threshold: {stale_days} days)")

    if vuln_count > 0:
        stale_findings.append(f"Open OSV vulnerabilities ({vuln_count}): {', '.join(osv.get('ids') or [])}")
        return ("CRITICAL_EOL" if len(stale_findings) > 1 else "STALE_REVIEW"), stale_findings

    if stale_findings:
        return "STALE_REVIEW", stale_findings
    return "HEALTHY", ["No explicit deprecation, archival, or staleness flags detected"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Check a package for deprecation, archival, EOL, and staleness (fail-closed).")
    parser.add_argument("--ecosystem", required=True, choices=["npm", "pypi", "crates", "go", "maven"])
    parser.add_argument("--package", required=True)
    parser.add_argument("--version", help="Specific pinned version to audit (defaults to latest)")
    parser.add_argument("--github", help="Optional GitHub repo override (owner/repo)")
    parser.add_argument("--stale-days", type=int, default=540, help="Days without release/push before STALE_REVIEW (default: 540)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    registry = inspect_registry(args.ecosystem, args.package, args.version)
    gh_repo = args.github or extract_github_repo(registry.get("repository_url"))
    github = inspect_github(gh_repo) if gh_repo else None
    osv = inspect_osv(args.ecosystem, args.package, registry.get("latest_version"))
    status, findings = classify(registry, github, osv, args.stale_days)

    report = {
        "ecosystem": args.ecosystem,
        "package": args.package,
        "status": status,
        "findings": findings,
        "registry": registry,
        "github": github,
        "osv": osv,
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
    if status == "ERROR":
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
