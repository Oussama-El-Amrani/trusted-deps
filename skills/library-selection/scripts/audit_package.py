#!/usr/bin/env python3
"""Zero-dependency mission-critical package audit CLI (Fail-Closed).

Queries package registries (npm, PyPI, crates.io, Go proxy, Maven Central),
GitHub repository health, deprecation flags, and OSV.dev vulnerabilities.

Exit codes:
  0 = PASS_HARD_GATES (all hard gates verified clean)
  1 = REJECT (one or more hard-gate failures)
  2 = REVIEW (warnings / manual verification required)
  3 = ERROR (network/API failure or package not found — fail-closed)
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

USER_AGENT = "trusted-deps-library-audit/1.0"

OSV_ECOSYSTEM_MAP = {
    "npm": "npm",
    "pypi": "PyPI",
    "crates": "crates.io",
    "go": "Go",
    "maven": "Maven",
}


def load_license_evaluator():
    """Load the shared strict SPDX evaluator from license-compliance skill."""
    checker_path = Path(__file__).resolve().parents[2] / "license-compliance" / "scripts" / "check_license.py"
    spec = importlib.util.spec_from_file_location("trusted_deps_check_license", checker_path)
    if spec and spec.loader:
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.evaluate_expression
    return None


def go_proxy_escape(module_path: str) -> str:
    """Encode uppercase letters in Go module paths as '!<lower>' per proxy.golang.org spec."""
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


def fetch_npm(package: str, version: str | None = None) -> dict[str, Any]:
    encoded = urllib.parse.quote(package, safe="@/")
    data, err = http_json(f"https://registry.npmjs.org/{encoded}")
    if err or not isinstance(data, dict):
        return {"error": err or "invalid npm response"}
    versions = data.get("versions") or {}
    target_ver = version or (data.get("dist-tags") or {}).get("latest")
    if target_ver not in versions:
        return {"error": f"Version '{target_ver}' not found for npm package '{package}'"}
    ver_meta = versions.get(target_ver, {})
    repo = ver_meta.get("repository") or data.get("repository")
    repo_url = repo.get("url") if isinstance(repo, dict) else repo
    lic = ver_meta.get("license") or data.get("license")
    if isinstance(lic, dict):
        lic = lic.get("type")
    times = data.get("time") or {}
    scripts = ver_meta.get("scripts") or {}
    install_hooks = [
        k for k in ("preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall") if k in scripts
    ]
    return {
        "latest_version": target_ver,
        "license": lic,
        "deprecated": bool(ver_meta.get("deprecated")),
        "deprecation_message": ver_meta.get("deprecated"),
        "created_at": times.get("created"),
        "last_release": times.get(target_ver) if target_ver else times.get("modified"),
        "direct_dependencies": len(ver_meta.get("dependencies") or {}),
        "maintainers_count": len(data.get("maintainers") or []),
        "install_hooks": install_hooks,
        "repository_url": repo_url,
    }


def fetch_pypi(package: str, version: str | None = None) -> dict[str, Any]:
    encoded = urllib.parse.quote(package)
    url = f"https://pypi.org/pypi/{encoded}/{urllib.parse.quote(version)}/json" if version else f"https://pypi.org/pypi/{encoded}/json"
    data, err = http_json(url)
    if err or not isinstance(data, dict):
        return {"error": err or "invalid PyPI response"}
    info = data.get("info") or {}
    target_ver = info.get("version")
    all_releases = data.get("releases") or {}
    # Compute earliest upload timestamp across all releases for slopsquatting age detection
    all_uploads = [
        f.get("upload_time_iso_8601")
        for files in all_releases.values()
        if isinstance(files, list)
        for f in files
        if f.get("upload_time_iso_8601")
    ]
    created_at = min(all_uploads) if all_uploads else None
    rel_files = (data.get("urls") or []) if version else (all_releases.get(target_ver, []) if target_ver else [])
    last_release = rel_files[0].get("upload_time_iso_8601") if rel_files else None
    yanked = bool(info.get("yanked")) or (bool(rel_files) and all(r.get("yanked") for r in rel_files))
    classifiers = info.get("classifiers") or []
    inactive = any("Development Status :: 7 - Inactive" in c for c in classifiers)
    project_urls = {k.lower(): v for k, v in (info.get("project_urls") or {}).items()}
    repo_url = (
        project_urls.get("source")
        or project_urls.get("source code")
        or project_urls.get("repository")
        or project_urls.get("github")
        or project_urls.get("homepage")
        or info.get("home_page")
    )
    lic = info.get("license_expression") or info.get("license")
    if not lic or len(str(lic)) > 80:
        lic_classifiers = [c.split("::")[-1].strip() for c in classifiers if c.startswith("License ::")]
        lic = lic_classifiers[0] if len(lic_classifiers) == 1 else (" OR ".join(lic_classifiers) if lic_classifiers else lic)
    raw_reqs = info.get("requires_dist") or []
    runtime_reqs = [r for r in raw_reqs if "extra ==" not in r and "extra==" not in r]
    return {
        "latest_version": target_ver,
        "license": lic,
        "deprecated": yanked or inactive,
        "deprecation_message": info.get("yanked_reason") or ("Development Status :: 7 - Inactive" if inactive else None),
        "created_at": created_at,
        "last_release": last_release,
        "direct_dependencies": len(runtime_reqs),
        "requires_python": info.get("requires_python"),
        "repository_url": repo_url,
    }


def fetch_crates(package: str, version: str | None = None) -> dict[str, Any]:
    encoded = urllib.parse.quote(package)
    data, err = http_json(f"https://crates.io/api/v1/crates/{encoded}")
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
        "license": matched.get("license"),
        "deprecated": bool(matched.get("yanked")),
        "deprecation_message": f"Crate version {target_ver} is yanked" if matched.get("yanked") else None,
        "created_at": crate.get("created_at"),
        "last_release": matched.get("created_at") or crate.get("updated_at"),
        "downloads": crate.get("downloads"),
        "recent_downloads": crate.get("recent_downloads"),
        "repository_url": crate.get("repository"),
    }


def fetch_go(package: str, version: str | None = None) -> dict[str, Any]:
    escaped = go_proxy_escape(package)
    encoded = urllib.parse.quote(escaped, safe="/!")
    info_url = f"https://proxy.golang.org/{encoded}/@v/{urllib.parse.quote(version)}.info" if version else f"https://proxy.golang.org/{encoded}/@latest"
    data, err = http_json(info_url)
    if err or not isinstance(data, dict):
        return {"error": err or "invalid Go proxy response"}
    resolved_ver = data.get("Version")
    deprecated = False
    dep_msg = None
    if resolved_ver:
        mod_raw, mod_err = http_fetch(f"https://proxy.golang.org/{encoded}/@v/{urllib.parse.quote(resolved_ver)}.mod")
        if mod_raw and not mod_err:
            if re.search(r"(?im)^//\s*Deprecated:", mod_raw):
                deprecated = True
                dep_msg = "go.mod contains '// Deprecated:' directive"
            elif re.search(rf"(?m)^\s*retract\s+{re.escape(resolved_ver)}\b", mod_raw):
                deprecated = True
                dep_msg = f"Version {resolved_ver} is retracted in go.mod"
    repo_url = f"https://{package}" if package.startswith("github.com/") else None
    return {
        "latest_version": resolved_ver,
        "license": None,
        "deprecated": deprecated,
        "deprecation_message": dep_msg,
        "last_release": data.get("Time"),
        "repository_url": repo_url,
    }


def fetch_maven(package: str, version: str | None = None) -> dict[str, Any]:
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
    target_ver = version or doc.get("latestVersion")
    ts = doc.get("timestamp")
    last_release = (
        dt.datetime.fromtimestamp(ts / 1000, tz=dt.timezone.utc).isoformat()
        if isinstance(ts, (int, float))
        else None
    )
    pom_license = None
    relocated_to = None
    repo_url = None
    if target_ver:
        g_path = group_id.replace(".", "/")
        pom_url = f"https://repo1.maven.org/maven2/{g_path}/{artifact_id}/{target_ver}/{artifact_id}-{target_ver}.pom"
        pom_raw, pom_err = http_fetch(pom_url)
        if pom_err and version:
            return {"error": f"Maven POM for {package}:{target_ver} not found: {pom_err}"}
        if pom_raw and not pom_err:
            try:
                root = ET.fromstring(pom_raw)
                ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
                lic_names = [
                    (el.text or "").strip()
                    for el in root.findall(f".//{ns}licenses/{ns}license/{ns}name")
                    if (el.text or "").strip()
                ]
                if lic_names:
                    pom_license = " OR ".join(lic_names)
                reloc = root.find(f".//{ns}distributionManagement/{ns}relocation")
                if reloc is not None:
                    rg = (reloc.findtext(f"{ns}groupId") or group_id).strip()
                    ra = (reloc.findtext(f"{ns}artifactId") or artifact_id).strip()
                    relocated_to = f"{rg}:{ra}"
                scm_url = root.findtext(f".//{ns}scm/{ns}url")
                if scm_url:
                    repo_url = scm_url.strip()
            except ET.ParseError:
                pass
    return {
        "latest_version": target_ver,
        "license": pom_license,
        "deprecated": bool(relocated_to),
        "deprecation_message": f"Maven artifact relocated to {relocated_to}" if relocated_to else None,
        "last_release": last_release,
        "repository_url": repo_url,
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
    if not version:
        return {"error": "Cannot query OSV without a resolved version (fail-closed)"}
    normalized_ver = version.lstrip("v") if ecosystem == "go" else version
    payload: dict[str, Any] = {
        "package": {"name": package, "ecosystem": osv_eco},
        "version": normalized_ver,
    }
    data, err = http_json("https://api.osv.dev/v1/query", method="POST", payload=payload)
    if err or not isinstance(data, dict):
        return {"error": err or "invalid OSV response"}
    vulns = data.get("vulns") or []
    summaries = [
        {
            "id": v.get("id"),
            "summary": v.get("summary"),
            "severity": (v.get("database_specific") or {}).get("severity") or v.get("severity"),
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


def resolve_license(registry: dict[str, Any], github: dict[str, Any] | None) -> str | None:
    """Prefer a concrete SPDX license; never let GitHub 'NOASSERTION' shadow a valid registry license."""
    gh_lic = (github or {}).get("license_spdx")
    reg_lic = registry.get("license")
    if gh_lic and gh_lic.upper() not in ("NOASSERTION", "NONE", "OTHER"):
        return gh_lic
    if reg_lic and str(reg_lic).upper() not in ("NOASSERTION", "NONE"):
        return str(reg_lic)
    return gh_lic or reg_lic


def evaluate_hard_gates(
    registry: dict[str, Any], github: dict[str, Any] | None, osv: dict[str, Any]
) -> dict[str, Any]:
    errors: list[str] = []
    failures: list[str] = []
    warnings: list[str] = []

    if registry.get("error"):
        errors.append(f"Registry lookup failed: {registry['error']}")
    if osv.get("error"):
        errors.append(f"OSV.dev vulnerability lookup failed: {osv['error']}")
    if github and github.get("error"):
        errors.append(f"GitHub repository check failed: {github['error']}")

    if registry.get("deprecated"):
        failures.append(f"Package flagged deprecated/yanked/relocated: {registry.get('deprecation_message')}")
    if github and (github.get("archived") or github.get("disabled")):
        failures.append(f"GitHub repository {github.get('repo')} is archived or disabled")
    elif github is None and not registry.get("error"):
        warnings.append("No verifiable GitHub source repository linked — verify source provenance manually")

    license_expr = resolve_license(registry, github)
    if not license_expr or str(license_expr).upper() in ("NOASSERTION", "NONE", "UNKNOWN"):
        warnings.append("License could not be automatically verified — run check_license.py against LICENSE file")
    else:
        evaluator = load_license_evaluator()
        if evaluator:
            lic_res = evaluator(str(license_expr))
            if lic_res["verdict"] != "ALLOWED":
                failures.append(
                    f"License '{license_expr}' rejected: {'; '.join(lic_res['rejected_reasons'])}"
                )
        else:
            errors.append(
                f"Cannot verify license '{license_expr}': sibling license-compliance/scripts/check_license.py not found (fail-closed)"
            )

    vuln_count = osv.get("count", 0)
    if vuln_count > 0:
        failures.append(f"OSV.dev reported {vuln_count} vulnerability record(s) for this version")

    # Slopsquatting / brand-new package warning
    pkg_age = days_since(registry.get("created_at"))
    if pkg_age is not None and pkg_age < 90:
        warnings.append(f"Very new package (created {pkg_age} days ago < 90d) — verify against slopsquatting/typosquatting")

    release_age = days_since(registry.get("last_release"))
    if release_age is not None and release_age > 540:
        warnings.append(f"Last release was {release_age} days ago (> 18 months); verify maintenance status")

    if registry.get("install_hooks"):
        warnings.append(f"Package defines install/lifecycle hooks {registry['install_hooks']}; inspect before installing")

    if failures:
        verdict = "REJECT"
    elif errors:
        verdict = "ERROR"
    elif warnings:
        verdict = "REVIEW"
    else:
        verdict = "PASS_HARD_GATES"

    return {
        "verdict": verdict,
        "resolved_license": license_expr,
        "failures": failures,
        "errors": errors,
        "warnings": warnings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit a candidate package for mission-critical adoption (fail-closed).")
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
    registry = fetchers[args.ecosystem](args.package, args.version)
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
        print(f"License           : {gates['resolved_license'] or 'UNKNOWN'}")
        print(f"Last Release      : {registry.get('last_release') or 'UNKNOWN'}")
        print(f"Deprecated        : {registry.get('deprecated')}")
        if github and not github.get("error"):
            print(f"GitHub Repo       : {github['repo']} (archived={github['archived']}, stars={github['stars']}, pushed={github['pushed_at']})")
        print(f"OSV Vulns         : {osv.get('count', 'ERROR')}")
        for fail in gates["failures"]:
            print(f"  [FAIL]  {fail}")
        for err in gates["errors"]:
            print(f"  [ERROR] {err}")
        for warn in gates["warnings"]:
            print(f"  [WARN]  {warn}")

    verdict = gates["verdict"]
    if verdict == "REJECT":
        return 1
    if verdict == "ERROR":
        return 3
    if verdict == "REVIEW":
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
