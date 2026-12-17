#!/usr/bin/env python3
"""Zero-dependency GitHub maintainer trust & maturity evaluator (Fail-Closed).

Distinguishes PRODUCTION_GRADE / COMMUNITY_MATURE projects from EARLY_STAGE
or HOBBY_OR_UNMAINTAINED repositories using GitHub API metadata.

Exit codes:
  0 = PRODUCTION_GRADE or COMMUNITY_MATURE
  1 = HOBBY_OR_UNMAINTAINED
  2 = EARLY_STAGE (conditional review required)
  3 = ERROR (API/network failure, rate limit, or invalid --repo — fail-closed)
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Any

USER_AGENT = "trusted-deps-dependency-trust/1.0"


def github_get(path: str, timeout: int = 15) -> tuple[Any | None, int | None, str | None]:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"https://api.github.com{path}", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw), resp.status, None
    except urllib.error.HTTPError as exc:
        return None, exc.code, f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:  # noqa: BLE001
        return None, None, str(exc)


def parse_iso(iso_ts: str | None) -> dt.datetime | None:
    if not iso_ts:
        return None
    try:
        parsed = dt.datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def days_since(iso_ts: str | None) -> int | None:
    parsed = parse_iso(iso_ts)
    return (dt.datetime.now(dt.timezone.utc) - parsed).days if parsed else None


def is_v1_or_higher(tag: str | None) -> bool:
    """Match SemVer >= 1.0.0 while avoiding date-based tags like release-2024.01."""
    if not tag:
        return False
    m = re.match(r"^v?([1-9]\d{0,2})\.\d+\.\d+", tag.strip())
    return bool(m)


def is_bot_contributor(contributor: dict[str, Any]) -> bool:
    ctype = str(contributor.get("type") or "").lower()
    login = str(contributor.get("login") or "").lower()
    return ctype == "bot" or login.endswith("[bot]") or login in ("dependabot", "renovate-bot", "github-actions")


def evaluate_trust(
    repo_meta: dict[str, Any],
    contributors: list[dict[str, Any]],
    releases: list[dict[str, Any]],
    has_ci: bool,
    has_security_md: bool,
) -> dict[str, Any]:
    red_flags: list[str] = []
    positive_signals: list[str] = []

    archived = bool(repo_meta.get("archived"))
    disabled = bool(repo_meta.get("disabled"))
    owner_type = (repo_meta.get("owner") or {}).get("type", "Unknown")
    created_dt = parse_iso(repo_meta.get("created_at"))
    pushed_dt = parse_iso(repo_meta.get("pushed_at"))
    age_days = days_since(repo_meta.get("created_at"))
    push_age_days = days_since(repo_meta.get("pushed_at"))
    active_span_days = (pushed_dt - created_dt).days if (created_dt and pushed_dt) else None
    stars = int(repo_meta.get("stargazers_count") or 0)
    open_issues = int(repo_meta.get("open_issues_count") or 0)

    # Filter out bots so dependabot/renovate cannot inflate bus factor
    human_contributors = [c for c in contributors if not is_bot_contributor(c)]
    total_commits = sum(int(c.get("contributions") or 0) for c in human_contributors)
    contrib_count = len(human_contributors)
    top1_share = (
        round((int(human_contributors[0].get("contributions") or 0) / total_commits) * 100, 1)
        if human_contributors and total_commits > 0
        else 100.0
    )
    meaningful_contribs = sum(
        1 for c in human_contributors if total_commits > 0 and (int(c.get("contributions") or 0) / total_commits) >= 0.05
    )

    # Release / tag analysis
    release_count = len(releases)
    latest_tag = releases[0].get("tag_name") or releases[0].get("name") if releases else None
    latest_release_age = days_since(releases[0].get("published_at")) if releases else None
    stable_semver = is_v1_or_higher(latest_tag)

    score = 0
    weekend_burst = (
        age_days is not None
        and push_age_days is not None
        and active_span_days is not None
        and age_days > 180
        and push_age_days > 180
        and active_span_days < 30
    )

    if archived or disabled:
        red_flags.append("Repository is archived or disabled (unmaintained)")
    if weekend_burst:
        red_flags.append(
            f"Weekend/short-burst pattern: active for only {active_span_days} days, then silent for {push_age_days} days"
        )

    if owner_type == "Organization":
        score += 20
        positive_signals.append("Hosted under an Organization account")
    else:
        red_flags.append("Hosted under a personal User account (higher ownership/bus-factor risk)")

    if meaningful_contribs >= 3 or (contrib_count >= 10 and top1_share < 75):
        score += 25
        positive_signals.append(f"Healthy human bus factor ({contrib_count}+ contributors, top-1 share {top1_share}%)")
    elif contrib_count >= 2 and top1_share < 90:
        score += 15
        positive_signals.append(f"Multiple human contributors ({contrib_count}, top-1 share {top1_share}%)")
    else:
        red_flags.append(f"Bus factor = 1 (human contributors={contrib_count}, top-1 commit share={top1_share}%)")

    if release_count >= 5 and stable_semver:
        score += 20
        positive_signals.append(f"Mature release history ({release_count}+ releases/tags, latest {latest_tag})")
    elif release_count >= 1:
        score += 10
        if not stable_semver:
            red_flags.append(f"Pre-1.0 or non-SemVer tag ({latest_tag}) — API stability not yet guaranteed")
    else:
        red_flags.append("Zero published GitHub releases or tags")

    if has_ci:
        score += 15
        positive_signals.append("Automated CI workflows detected (.github/workflows)")
    else:
        red_flags.append("No GitHub Actions CI workflows detected")

    if has_security_md:
        score += 10
        positive_signals.append("SECURITY.md disclosure policy present")
    else:
        red_flags.append("No SECURITY.md vulnerability disclosure policy found")

    if age_days is not None and age_days >= 365:
        score += 10
        positive_signals.append(f"Established project age ({age_days} days)")
    elif age_days is not None and age_days < 180:
        red_flags.append(f"Very young repository ({age_days} days old < 180d — capped at EARLY_STAGE)")

    if push_age_days is not None and push_age_days > 540:
        red_flags.append(f"No repository push in {push_age_days} days (> 18 months)")
    elif push_age_days is not None and push_age_days <= 180:
        positive_signals.append(f"Active recent commits (pushed {push_age_days} days ago)")

    # Tier classification with anti-spoofing age cap and strict bus-factor >= 2 gate
    if archived or disabled or weekend_burst:
        tier = "HOBBY_OR_UNMAINTAINED"
    elif age_days is not None and age_days < 180:
        tier = "EARLY_STAGE" if score >= 40 else "HOBBY_OR_UNMAINTAINED"
    elif score >= 80 and contrib_count >= 2 and top1_share < 90 and not (push_age_days is not None and push_age_days > 540):
        tier = "PRODUCTION_GRADE"
    elif score >= 60 and contrib_count >= 2 and top1_share < 95 and not (push_age_days is not None and push_age_days > 540):
        tier = "COMMUNITY_MATURE"
    elif score >= 40 and (push_age_days is None or push_age_days <= 365):
        tier = "EARLY_STAGE"
    else:
        tier = "HOBBY_OR_UNMAINTAINED"

    return {
        "tier": tier,
        "trust_score": score,
        "metrics": {
            "owner_type": owner_type,
            "archived": archived,
            "age_days": age_days,
            "push_age_days": push_age_days,
            "active_span_days": active_span_days,
            "stars": stars,
            "open_issues": open_issues,
            "human_contributors_sampled": contrib_count,
            "top1_commit_share_pct": top1_share,
            "meaningful_contributors": meaningful_contribs,
            "releases_or_tags_sampled": release_count,
            "latest_tag": latest_tag,
            "latest_release_age_days": latest_release_age,
            "has_ci": has_ci,
            "has_security_md": has_security_md,
        },
        "positive_signals": positive_signals,
        "red_flags": red_flags,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate whether a GitHub repository is production-maintained or a hobby/unmaintained project (fail-closed)."
    )
    parser.add_argument("--repo", required=True, help="GitHub repository in owner/repo format")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    repo = args.repo.strip().strip("/")
    if "/" not in repo:
        print("Error: --repo must be in 'owner/repo' format", file=sys.stderr)
        return 3

    repo_meta, status, err = github_get(f"/repos/{repo}")
    if err or not isinstance(repo_meta, dict):
        print(json.dumps({"repo": repo, "status": "ERROR", "error": err or f"HTTP {status}"}, indent=2))
        return 3

    def is_transient_or_auth_error(code: int | None, err_msg: str | None) -> bool:
        return bool(err_msg) and (code is None or code in (401, 403, 429, 500, 502, 503, 504))

    contribs_raw, c_status, c_err = github_get(f"/repos/{repo}/contributors?per_page=30")
    if is_transient_or_auth_error(c_status, c_err):
        print(json.dumps({"repo": repo, "status": "ERROR", "error": f"Contributors API failed: {c_err}"}, indent=2))
        return 3
    contributors = contribs_raw if isinstance(contribs_raw, list) else []

    releases_raw, r_status, r_err = github_get(f"/repos/{repo}/releases?per_page=10")
    if is_transient_or_auth_error(r_status, r_err):
        print(json.dumps({"repo": repo, "status": "ERROR", "error": f"Releases API failed: {r_err}"}, indent=2))
        return 3
    releases = releases_raw if isinstance(releases_raw, list) else []
    if not releases:
        tags_raw, t_status, t_err = github_get(f"/repos/{repo}/tags?per_page=10")
        if is_transient_or_auth_error(t_status, t_err):
            print(json.dumps({"repo": repo, "status": "ERROR", "error": f"Tags API failed: {t_err}"}, indent=2))
            return 3
        if isinstance(tags_raw, list):
            releases = tags_raw

    workflows_raw, wf_status, wf_err = github_get(f"/repos/{repo}/contents/.github/workflows")
    if is_transient_or_auth_error(wf_status, wf_err):
        print(json.dumps({"repo": repo, "status": "ERROR", "error": f"Workflows API failed: {wf_err}"}, indent=2))
        return 3
    has_ci = wf_status == 200 and isinstance(workflows_raw, list) and len(workflows_raw) > 0

    # Use GitHub community profile API to detect both repo-level and org-level .github/SECURITY.md
    profile_raw, p_status, p_err = github_get(f"/repos/{repo}/community/profile")
    if is_transient_or_auth_error(p_status, p_err):
        print(json.dumps({"repo": repo, "status": "ERROR", "error": f"Community profile API failed: {p_err}"}, indent=2))
        return 3
    has_security_md = bool(
        isinstance(profile_raw, dict) and ((profile_raw.get("files") or {}).get("security") is not None)
    )
    if not has_security_md:
        _, sec_root_status, sec_root_err = github_get(f"/repos/{repo}/contents/SECURITY.md")
        if is_transient_or_auth_error(sec_root_status, sec_root_err):
            print(json.dumps({"repo": repo, "status": "ERROR", "error": f"SECURITY.md API failed: {sec_root_err}"}, indent=2))
            return 3
        has_security_md = sec_root_status == 200

    result = evaluate_trust(repo_meta, contributors, releases, has_ci, has_security_md)
    report = {"repo": repo, **result}

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"=== Dependency Trust Audit: {repo} ===")
        print(f"Trust Tier  : {result['tier']} (score={result['trust_score']}/100)")
        m = result["metrics"]
        print(
            f"Summary     : owner={m['owner_type']}, human_contributors={m['human_contributors_sampled']} "
            f"(top1={m['top1_commit_share_pct']}%), latest={m['latest_tag'] or 'none'}, "
            f"CI={m['has_ci']}, SECURITY.md={m['has_security_md']}"
        )
        if result["positive_signals"]:
            print("Positive Signals:")
            for s in result["positive_signals"]:
                print(f"  [+] {s}")
        if result["red_flags"]:
            print("Red Flags:")
            for r in result["red_flags"]:
                print(f"  [!] {r}")

    if result["tier"] == "HOBBY_OR_UNMAINTAINED":
        return 1
    if result["tier"] == "EARLY_STAGE":
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
