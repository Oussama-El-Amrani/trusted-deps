---
name: dependency-deprecation-audit
description: >-
  Audits existing or candidate dependencies for deprecation, end-of-life (EOL),
  repository archival, yanked/retracted versions, and silent abandonment across
  Go, JavaScript/TypeScript, Python, Rust, and Java. Use when auditing a
  project's dependency manifests, checking whether a package is still actively
  maintained, or planning a safe migration off a deprecated library in
  mission-critical software.
---

# Dependency Deprecation & Maintenance Audit

Silent abandonment is one of the highest-impact risks in mission-critical
software: unmaintained dependencies stop receiving security patches and break
during runtime/OS upgrades. Use this workflow to detect explicit and implicit
deprecation and plan safe replacements.

## Step 1: Collect Target Dependencies

Identify the packages to audit from the project's manifest(s):
- **Go**: `go.mod` (direct dependencies without `// indirect`)
- **JS/TS**: `package.json` (`dependencies`)
- **Python**: `pyproject.toml` / `requirements.txt`
- **Rust**: `Cargo.toml` (`[dependencies]`)
- **Java**: `pom.xml` / `build.gradle`

## Step 2: Run the Automated Deprecation & Staleness Checker

Run the bundled zero-dependency checker for each package:

```bash
python3 scripts/check_deprecation.py --ecosystem <go|npm|pypi|crates|maven> --package <name> [--github owner/repo] [--stale-days 540] [--json]
```

If running offline, inspect the signals documented in
[references/deprecation-signals.md](./references/deprecation-signals.md) using
local registry/lockfile metadata and clearly mark any unverified checks.

## Step 3: Classify Each Dependency

Assign every audited dependency one of four lifecycle states:

| State | Criteria | Required Action |
| :--- | :--- | :--- |
| **`CRITICAL_EOL`** | Deprecated/archived **AND** has open CVEs or blocks an LTS runtime upgrade | Immediate replacement (P0/P1) |
| **`DEPRECATED`** | Explicitly flagged deprecated, yanked, retracted, relocated, or GitHub repo archived | Schedule replacement; block new usage immediately |
| **`STALE_REVIEW`** | No release/commit in > 18 months (`540` days) without explicit "feature-complete" status | Investigate maintainer vitality, issue triage, and LTS compatibility |
| **`HEALTHY`** | Active maintenance (or verified stable/feature-complete with active security response) | No action; keep version pinned & monitored |

## Step 4: Plan Safe Replacement

For any **`CRITICAL_EOL`** or **`DEPRECATED`** dependency:

1. Select a replacement using [library-selection](../library-selection/SKILL.md)
   and verify its license with [license-compliance](../license-compliance/SKILL.md).
2. Execute the zero-downtime replacement pattern in
   [references/migration-playbook.md](./references/migration-playbook.md)
   (introduce adapter interface -> parallel test/canary -> cutover -> remove
   old dependency & regenerate SBOM).
