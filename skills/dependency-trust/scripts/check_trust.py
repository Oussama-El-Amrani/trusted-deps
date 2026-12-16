#!/usr/bin/env python3
"""Zero-dependency GitHub maintainer trust & maturity evaluator.

Distinguishes PRODUCTION_GRADE / COMMUNITY_MATURE projects from EARLY_STAGE
or HOBBY_OR_UNMAINTAINED repositories using GitHub API metadata.

Exit codes:
  0 = PRODUCTION_GRADE or COMMUNITY_MATURE
  1 = HOBBY_OR_UNMAINTAINED
  2 = EARLY_STAGE (conditional review required)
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

USER_AGENT = "safedep-dependency-trust/1.0"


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


def is_v1_or_higher(tag: str | None) -> bool:
    if not tag:
        return False
    m = re.search(r"(\d+)\.\d+", tag)
    return bool(m and int(m.group(1)) >= 1)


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
    age_days = days_since(repo_meta.get("created_at"))
    push_age_days = days_since(repo_meta.get("pushed_at"))
    stars = int(repo_meta.get("stargazers_count") or 0)
    open_issues = int(repo_meta.get("open_issues_count") or 0)

    # Contributor / bus factor analysis
    total_commits = sum(int(c.get("contributions") or 0) for c in contributors)
    contrib_count = len(contributors)
    top1_share = (
        round((int(contributors[0].get("contributions") or 0) / total_commits) * 100, 1)
        if contributors and total_commits > 0
        else 100.0
    )
    meaningful_contribs = sum(
        1 for c in contributors if total_commits > 0 and (int(c.get("contributions") or 0) / total_commits) >= 0.05
    )

    # Release analysis
    release_count = len(releases)
    latest_tag = releases[0].get("tag_name") if releases else None
    latest_release_age = days_since(releases[0].get("published_at")) if releases else None
    stable_semver = is_v1_or_higher(latest_tag)

    # Score & flag evaluation
    score = 0

    if archived or disabled:
        red_flags.append("Repository is archived or disabled (unmaintained)")
    if owner_type == "Organization":
        score += 20
        positive_signals.append("Hosted under an Organization account")
    else:
        red_flags.append("Hosted under a personal User account (higher ownership/bus-factor risk)")

    if meaningful_contribs >= 3 or (contrib_count >= 10 and top1_share < 75):
        score += 25
        positive_signals.append(f"Healthy bus factor ({contrib_count}+ contributors, top-1 share {top1_share}%)")
    elif contrib_count >= 2 and top1_share < 90:
        score += 15
        positive_signals.append(f"Multiple contributors ({contrib_count}, top-1 share {top1_share}%)")
    else:
        red_flags.append(f"Bus factor = 1 (contributors={contrib_count}, top-1 commit share={top1_share}%)")

    if release_count >= 5 and stable_semver:
        score += 20
        positive_signals.append(f"Mature release history ({release_count}+ releases, latest {latest_tag})")
    elif release_count >= 1:
        score += 10
        if not stable_semver:
            red_flags.append(f"Pre-1.0 version ({latest_tag}) — API stability not yet guaranteed")
    else:
        red_flags.append("Zero published GitHub releases")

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
        red_flags.append(f"Very young repository ({age_days} days old)")

    if push_age_days is not None and push_age_days > 540:
        red_flags.append(f"No repository push in {push_age_days} days (> 18 months)")
    elif push_age_days is not None and push_age_days <= 180:
        positive_signals.append(f"Active recent commits (pushed {push_age_days} days ago)")

    # Tier classification
    if archived or disabled:
        tier = "HOBBY_OR_UNMAINTAINED"
    elif score >= 80 and not (push_age_days is not None and push_age_days > 540):
        tier = "PRODUCTION_GRADE"
    elif score >= 60 and not (contrib_count <= 1 and (push_age_days or 0) > 365):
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
            "stars": stars,
            "open_issues": open_issues,
            "contributors_sampled": contrib_count,
            "top1_commit_share_pct": top1_share,
            "meaningful_contributors": meaningful_contribs,
            "releases_sampled": release_count,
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
        description="Evaluate whether a GitHub repository is production-maintained or a hobby/unmaintained project."
    )
    parser.add_argument("--repo", required=True, help="GitHub repository in owner/repo format")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    repo = args.repo.strip().strip("/")
    if "/" not in repo:
        print("Error: --repo must be in 'owner/repo' format", file=sys.stderr)
        return 2

    repo_meta, _, err = github_get(f"/repos/{repo}")
    if err or not isinstance(repo_meta, dict):
        print(json.dumps({"repo": repo, "error": err or "Failed to fetch repository"}, indent=2))
        return 2

    contribs_raw, _, _ = github_get(f"/repos/{repo}/contributors?per_page=30")
    contributors = contribs_raw if isinstance(contribs_raw, list) else []

    releases_raw, _, _ = github_get(f"/repos/{repo}/releases?per_page=10")
    releases = releases_raw if isinstance(releases_raw, list) else []

    workflows_raw, wf_status, _ = github_get(f"/repos/{repo}/contents/.github/workflows")
    has_ci = wf_status == 200 and isinstance(workflows_raw, list) and len(workflows_raw) > 0

    _, sec_root_status, _ = github_get(f"/repos/{repo}/contents/SECURITY.md")
    _, sec_gh_status, _ = (None, 200, None) if sec_root_status == 200 else github_get(f"/repos/{repo}/contents/.github/SECURITY.md")
    has_security_md = sec_root_status == 200 or sec_gh_status == 200

    result = evaluate_trust(repo_meta, contributors, releases, has_ci, has_security_md)
    report = {"repo": repo, **result}

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"=== Dependency Trust Audit: {repo} ===")
        print(f"Trust Tier  : {result['tier']} (score={result['trust_score']}/100)")
        m = result["metrics"]
        print(
            f"Summary     : owner={m['owner_type']}, contributors={m['contributors_sampled']} "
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
