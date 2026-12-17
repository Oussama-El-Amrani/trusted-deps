#!/usr/bin/env python3
"""Zero-dependency Category Peer Benchmark CLI (Fail-Closed).

Compares a current (or candidate) dependency against 1..N competing peers in
the same ecosystem and functional category across 4 weighted pillars (0-100):
  1. Adoption & Ecosystem Consensus (30 pts)
  2. Maintenance & Longevity        (25 pts)
  3. Bus Factor & Trust             (25 pts)
  4. Security Track Record          (20 pts)

Verdicts & Exit Codes:
  0 = STANDARD_CHOICE       (current is at/near the top production-grade standard)
  1 = HOBBY_OR_NICHE_CHOICE (current is hobby/single-maintainer/deprecated and a stronger standard exists)
  2 = BETTER_STANDARD_EXISTS (current is viable, but a significantly stronger mainstream peer exists)
  3 = ERROR                 (all lookups failed or invalid arguments — fail-closed)
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import sys
import urllib.parse
from pathlib import Path
from typing import Any

USER_AGENT = "trusted-deps-peer-benchmark/1.0"


def load_sibling(name: str, rel_parts: tuple[str, ...]):
    path = Path(__file__).resolve().parents[2].joinpath(*rel_parts)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec and spec.loader:
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    return None


def fetch_monthly_downloads(ecosystem: str, package: str, http_json_fn, registry: dict[str, Any]) -> int | None:
    if ecosystem == "npm":
        encoded = urllib.parse.quote(package, safe="@/")
        data, err = http_json_fn(f"https://api.npmjs.org/downloads/point/last-month/{encoded}")
        if not err and isinstance(data, dict) and isinstance(data.get("downloads"), int):
            return data["downloads"]
    elif ecosystem == "crates":
        # crates.io recent_downloads covers 90 days -> divide by 3 for monthly equivalent
        recent_dl = registry.get("recent_downloads")
        if isinstance(recent_dl, int):
            return recent_dl // 3
        dl = registry.get("downloads")
        return int(dl) if isinstance(dl, int) else None
    elif ecosystem == "pypi":
        encoded = urllib.parse.quote(package.lower())
        data, err = http_json_fn(f"https://pypistats.org/api/packages/{encoded}/recent")
        if not err and isinstance(data, dict):
            last_month = (data.get("data") or {}).get("last_month")
            if isinstance(last_month, int):
                return last_month
    return None


def score_candidate(
    *,
    ecosystem: str,
    package: str,
    registry: dict[str, Any],
    trust: dict[str, Any] | None,
    osv: dict[str, Any],
    downloads: int | None,
    license_ok: bool | None,
) -> dict[str, Any]:
    """Compute transparent 0-100 peer benchmark score across 4 pillars."""
    errors: list[str] = []
    if registry.get("error"):
        errors.append(f"registry: {registry['error']}")
    if osv.get("error"):
        errors.append(f"osv: {osv['error']}")
    if trust and trust.get("error"):
        errors.append(f"trust: {trust['error']}")

    metrics = (trust or {}).get("metrics") or {}
    stars = int(metrics.get("stars") or 0)
    owner_type = metrics.get("owner_type", "Unknown")
    human_contribs = int(metrics.get("human_contributors_sampled") or 0)
    top1_share = float(metrics.get("top1_commit_share_pct") if metrics.get("top1_commit_share_pct") is not None else 100.0)
    has_ci = bool(metrics.get("has_ci"))
    has_sec = bool(metrics.get("has_security_md"))
    age_days = metrics.get("age_days")
    push_age = metrics.get("push_age_days")
    trust_tier = (trust or {}).get("tier") or "UNKNOWN"

    # 1. Adoption & Ecosystem Consensus (30 pts)
    adoption = 0
    if downloads is not None and downloads > 0:
        # Log10 scale: 1k -> ~9, 100k -> ~15, 1M -> 18, 10M+ -> 20
        adoption += min(20, max(0, int(round((math.log10(downloads) - 2.0) * 4.0))))
    elif stars > 0:
        # Fallback when ecosystem doesn't expose monthly downloads (Go/Maven)
        adoption += min(20, max(0, int(round((math.log10(stars + 1) - 1.0) * 6.5))))
    if stars >= 5000:
        adoption += 6
    elif stars >= 1000:
        adoption += 4
    elif stars >= 200:
        adoption += 2
    if owner_type == "Organization":
        adoption += 4
    adoption = min(30, adoption)

    # 2. Maintenance & Longevity (25 pts)
    maintenance = 0
    deprecated = bool(registry.get("deprecated")) or bool(metrics.get("archived"))
    if not deprecated:
        maintenance += 10
        if push_age is not None:
            if push_age <= 180:
                maintenance += 10
            elif push_age <= 365:
                maintenance += 6
            elif push_age <= 540:
                maintenance += 3
        if age_days is not None and age_days >= 365:
            maintenance += 5
        elif age_days is not None and age_days >= 180:
            maintenance += 2
    maintenance = min(25, maintenance)

    # 3. Bus Factor & Trust (25 pts)
    trust_pts = 0
    if not deprecated:
        if human_contribs >= 5 and top1_share < 75:
            trust_pts += 12
        elif human_contribs >= 2 and top1_share < 90:
            trust_pts += 7
        if owner_type == "Organization":
            trust_pts += 5
        if has_ci:
            trust_pts += 4
        if has_sec:
            trust_pts += 4
    trust_pts = min(25, trust_pts)

    # 4. Security Track Record (20 pts)
    security = 0
    vuln_count = osv.get("count")
    if vuln_count == 0:
        security += 12
    elif isinstance(vuln_count, int) and vuln_count > 0:
        security += 0
    if license_ok is True:
        security += 8
    security = min(20, security)

    total = adoption + maintenance + trust_pts + security
    return {
        "ecosystem": ecosystem,
        "package": package,
        "version": registry.get("latest_version"),
        "total_score": total,
        "pillars": {
            "adoption_30": adoption,
            "maintenance_25": maintenance,
            "trust_25": trust_pts,
            "security_20": security,
        },
        "trust_tier": trust_tier,
        "deprecated": deprecated,
        "downloads": downloads,
        "stars": stars,
        "owner_type": owner_type,
        "human_contributors": human_contribs,
        "top1_commit_share_pct": top1_share,
        "osv_vulns": vuln_count,
        "license": registry.get("license") or ((trust or {}).get("metrics") or {}).get("license_spdx"),
        "license_ok": license_ok,
        "errors": errors,
    }


def is_eligible_standard(candidate: dict[str, Any]) -> bool:
    """Only verified, clean, permissive-licensed, CVE-free, mature peers may be recommended."""
    return (
        not candidate["errors"]
        and not candidate["deprecated"]
        and candidate["license_ok"] is True
        and candidate["osv_vulns"] == 0
        and candidate["trust_tier"] in ("PRODUCTION_GRADE", "COMMUNITY_MATURE")
        and candidate["total_score"] >= 70
    )


def classify_benchmark(
    current: dict[str, Any],
    peers: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compare current package against eligible ranked peers and emit fail-closed verdict."""
    if current["errors"]:
        return {
            "verdict": "ERROR",
            "recommended_standard": None,
            "score_gap": 0,
            "reasons": [f"Current package lookup failed ({'; '.join(current['errors'])}) — fail-closed"],
        }
    if not peers:
        return {
            "verdict": "STANDARD_CHOICE",
            "recommended_standard": current["package"],
            "score_gap": 0,
            "reasons": ["No competing peers provided"],
        }
    if all(p["errors"] for p in peers):
        return {
            "verdict": "ERROR",
            "recommended_standard": None,
            "score_gap": 0,
            "reasons": ["All peer lookups failed — cannot verify category benchmark (fail-closed)"],
        }

    eligible_peers = sorted([p for p in peers if is_eligible_standard(p)], key=lambda c: c["total_score"], reverse=True)
    top_peer = eligible_peers[0] if eligible_peers else None
    if not top_peer:
        return {
            "verdict": "STANDARD_CHOICE" if is_eligible_standard(current) else "HOBBY_OR_NICHE_CHOICE",
            "recommended_standard": current["package"] if is_eligible_standard(current) else None,
            "score_gap": 0,
            "reasons": ["No competing peer passed all mission-critical eligibility gates (permissive license, 0 CVEs, mature trust tier)"],
        }

    gap = top_peer["total_score"] - current["total_score"]
    reasons: list[str] = []

    current_is_hobby_or_niche = (
        current["deprecated"]
        or current["trust_tier"] == "HOBBY_OR_UNMAINTAINED"
        or (current["owner_type"] == "User" and current["human_contributors"] <= 1)
    )

    if current_is_hobby_or_niche and gap > 0:
        if current["deprecated"]:
            reasons.append(f"Current package '{current['package']}' is deprecated/archived")
        if current["trust_tier"] == "HOBBY_OR_UNMAINTAINED":
            reasons.append(f"Current package trust tier is HOBBY_OR_UNMAINTAINED (score {current['total_score']}/100)")
        if current["owner_type"] == "User" and current["human_contributors"] <= 1:
            reasons.append("Current package is a single-maintainer personal repository (bus factor = 1)")
        reasons.append(
            f"Recommended industry standard '{top_peer['package']}' scores {top_peer['total_score']}/100 "
            f"(+{gap} pts, tier={top_peer['trust_tier']}, stars={top_peer['stars']}, 0 CVEs, permissive license)"
        )
        return {
            "verdict": "HOBBY_OR_NICHE_CHOICE",
            "recommended_standard": top_peer["package"],
            "score_gap": gap,
            "reasons": reasons,
        }

    if gap >= 15:
        reasons.append(
            f"A significantly stronger mainstream standard exists: '{top_peer['package']}' "
            f"({top_peer['total_score']}/100 vs {current['total_score']}/100, +{gap} pts, tier={top_peer['trust_tier']})"
        )
        return {
            "verdict": "BETTER_STANDARD_EXISTS",
            "recommended_standard": top_peer["package"],
            "score_gap": gap,
            "reasons": reasons,
        }

    reasons.append(
        f"Current package '{current['package']}' ({current['total_score']}/100) is competitive with top eligible peer "
        f"'{top_peer['package']}' ({top_peer['total_score']}/100)"
    )
    return {
        "verdict": "STANDARD_CHOICE",
        "recommended_standard": current["package"] if current["total_score"] >= top_peer["total_score"] else top_peer["package"],
        "score_gap": gap,
        "reasons": reasons,
    }


def evaluate_live_package(
    ecosystem: str,
    package: str,
    github_override: str | None,
    audit_pkg_mod,
    trust_mod,
    lic_mod,
) -> dict[str, Any]:
    fetchers = {
        "npm": audit_pkg_mod.fetch_npm,
        "pypi": audit_pkg_mod.fetch_pypi,
        "crates": audit_pkg_mod.fetch_crates,
        "go": audit_pkg_mod.fetch_go,
        "maven": audit_pkg_mod.fetch_maven,
    }
    registry = fetchers[ecosystem](package, None)
    gh_repo = github_override or audit_pkg_mod.extract_github_repo(registry.get("repository_url"))

    def is_gh_api_err(code: int | None, err_msg: str | None) -> bool:
        return bool(err_msg) and (code is None or code in (401, 403, 429, 500, 502, 503, 504))

    trust_res: dict[str, Any] | None = None
    gh_lic: str | None = None
    if gh_repo:
        repo_meta, _, err = trust_mod.github_get(f"/repos/{gh_repo}")
        if err or not isinstance(repo_meta, dict):
            trust_res = {"error": err or "GitHub lookup failed"}
        else:
            gh_lic = (repo_meta.get("license") or {}).get("spdx_id")
            contribs_raw, c_st, c_err = trust_mod.github_get(f"/repos/{gh_repo}/contributors?per_page=30")
            releases_raw, r_st, r_err = trust_mod.github_get(f"/repos/{gh_repo}/releases?per_page=10")
            wf_raw, wf_st, wf_err = trust_mod.github_get(f"/repos/{gh_repo}/contents/.github/workflows")
            prof_raw, p_st, p_err = trust_mod.github_get(f"/repos/{gh_repo}/community/profile")
            api_err = (
                (f"contributors: {c_err}" if is_gh_api_err(c_st, c_err) else None)
                or (f"releases: {r_err}" if is_gh_api_err(r_st, r_err) else None)
                or (f"workflows: {wf_err}" if is_gh_api_err(wf_st, wf_err) else None)
                or (f"community/profile: {p_err}" if is_gh_api_err(p_st, p_err) else None)
            )
            if api_err:
                trust_res = {"error": f"GitHub API error ({api_err})"}
            else:
                contributors = contribs_raw if isinstance(contribs_raw, list) else []
                releases = releases_raw if isinstance(releases_raw, list) else []
                if not releases:
                    tags_raw, t_st, t_err = trust_mod.github_get(f"/repos/{gh_repo}/tags?per_page=10")
                    if is_gh_api_err(t_st, t_err):
                        trust_res = {"error": f"GitHub API error (tags: {t_err})"}
                    elif isinstance(tags_raw, list):
                        releases = tags_raw
                if trust_res is None:
                    has_ci = wf_st == 200 and isinstance(wf_raw, list) and len(wf_raw) > 0
                    has_sec = bool(isinstance(prof_raw, dict) and ((prof_raw.get("files") or {}).get("security") is not None))
                    if not has_sec:
                        _, s_st, s_err = trust_mod.github_get(f"/repos/{gh_repo}/contents/SECURITY.md")
                        if is_gh_api_err(s_st, s_err):
                            trust_res = {"error": f"GitHub API error (SECURITY.md: {s_err})"}
                        else:
                            has_sec = s_st == 200
                    if trust_res is None:
                        trust_res = trust_mod.evaluate_trust(repo_meta, contributors, releases, has_ci, has_sec)
                        trust_res["metrics"]["license_spdx"] = gh_lic

    osv = audit_pkg_mod.fetch_osv(ecosystem, package, registry.get("latest_version"))
    downloads = fetch_monthly_downloads(ecosystem, package, audit_pkg_mod.http_json, registry)

    lic_expr = audit_pkg_mod.resolve_license(registry, {"license_spdx": gh_lic} if gh_lic else None)
    license_ok: bool | None = None
    if lic_expr and str(lic_expr).upper() not in ("NOASSERTION", "NONE", "UNKNOWN") and lic_mod:
        license_ok = lic_mod.evaluate_expression(str(lic_expr))["verdict"] == "ALLOWED"

    return score_candidate(
        ecosystem=ecosystem,
        package=package,
        registry=registry,
        trust=trust_res,
        osv=osv,
        downloads=downloads,
        license_ok=license_ok,
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark a dependency against competing category peers to identify industry-standard leaders."
    )
    parser.add_argument("--ecosystem", required=True, choices=["npm", "pypi", "crates", "go", "maven"])
    parser.add_argument("--current", required=True, help="Current or candidate package name")
    parser.add_argument("--peers", required=True, help="Comma-separated list of competing peer package names")
    parser.add_argument("--category", default="unspecified", help="Functional category (e.g. 'YAML parser', 'HTTP router')")
    parser.add_argument("--github-map", default="", help="Optional comma-separated pkg=owner/repo overrides")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output")
    args = parser.parse_args()

    audit_pkg_mod = load_sibling("trusted_deps_audit_pkg", ("library-selection", "scripts", "audit_package.py"))
    trust_mod = load_sibling("trusted_deps_check_trust", ("dependency-trust", "scripts", "check_trust.py"))
    lic_mod = load_sibling("trusted_deps_check_license", ("license-compliance", "scripts", "check_license.py"))
    if not audit_pkg_mod or not trust_mod or not lic_mod:
        print("Error: required sibling scripts (audit_package.py / check_trust.py / check_license.py) not found (fail-closed)", file=sys.stderr)
        return 3

    gh_overrides: dict[str, str] = {}
    for pair in args.github_map.split(","):
        if "=" in pair:
            k, v = pair.split("=", 1)
            gh_overrides[k.strip()] = v.strip()

    peer_names = [p.strip() for p in args.peers.split(",") if p.strip() and p.strip() != args.current.strip()]
    if not peer_names:
        print("Error: --peers must include at least one competing package distinct from --current", file=sys.stderr)
        return 3

    current_score = evaluate_live_package(args.ecosystem, args.current.strip(), gh_overrides.get(args.current.strip()), audit_pkg_mod, trust_mod, lic_mod)
    peer_scores = [
        evaluate_live_package(args.ecosystem, p, gh_overrides.get(p), audit_pkg_mod, trust_mod, lic_mod)
        for p in peer_names
    ]

    decision = classify_benchmark(current_score, peer_scores)
    ranked = sorted([current_score] + peer_scores, key=lambda x: x["total_score"], reverse=True)
    report = {
        "ecosystem": args.ecosystem,
        "category": args.category,
        "current": current_score["package"],
        "decision": decision,
        "ranking": ranked,
    }

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"=== Category Peer Benchmark [{args.ecosystem}] :: {args.category} ===")
        print(f"Current Package : {current_score['package']} ({current_score['total_score']}/100, tier={current_score['trust_tier']})")
        print(f"Verdict         : {decision['verdict']}")
        if decision["recommended_standard"]:
            print(f"Top Standard    : {decision['recommended_standard']} (gap={decision['score_gap']:+d} pts)")
        print("\nSide-by-Side Ranking:")
        print(f"  {'Package':32s} {'Score':>5s} {'Adopt':>5s} {'Maint':>5s} {'Trust':>5s} {'Sec':>4s} {'Tier':22s} {'Stars':>7s} {'CVEs':>4s}")
        for c in ranked:
            marker = "*" if c["package"] == current_score["package"] else " "
            p = c["pillars"]
            cves = str(c["osv_vulns"]) if c["osv_vulns"] is not None else "ERR"
            print(
                f"{marker} {c['package'][:31]:32s} {c['total_score']:5d} "
                f"{p['adoption_30']:5d} {p['maintenance_25']:5d} {p['trust_25']:5d} {p['security_20']:4d} "
                f"{c['trust_tier'][:21]:22s} {c['stars']:7d} {cves:>4s}"
            )
        print("\nEvidence:")
        for r in decision["reasons"]:
            print(f"  - {r}")

    verdict = decision["verdict"]
    if verdict == "HOBBY_OR_NICHE_CHOICE":
        return 1
    if verdict == "BETTER_STANDARD_EXISTS":
        return 2
    if verdict == "ERROR":
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
