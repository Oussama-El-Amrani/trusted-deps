---
name: dependency-trust
description: >-
  Evaluates whether a library or package is a trusted, production-maintained
  project or a hobby/weekend project that is risky or unmaintained. Use whenever
  assessing maintainer credibility, bus factor, organization/foundation backing,
  release discipline, CI/test maturity, issue/PR responsiveness, or hobby-project
  red flags before adopting or keeping a dependency in mission-critical software.
---

# Dependency Trust & Maintainer Credibility Audit

Stars alone do not make a library production-ready. Many viral GitHub
repositories are weekend experiments, single-maintainer prototypes, or
abandoned side projects. Use this skill to separate **battle-tested,
production-maintained dependencies** from **hobby or unmaintained projects**.

## Step 1: Run the Automated Trust & Maturity Script

Run the bundled zero-dependency checker against the dependency's GitHub
repository (`owner/repo`):

```bash
python3 scripts/check_trust.py --repo <owner/repo> [--json]
```

> Set `GITHUB_TOKEN` in the environment to avoid GitHub API rate limits.

The script inspects:
- **Ownership & Governance**: Organization account vs personal user account
- **Bus Factor & Contributor Concentration**: Number of contributors and top-1
  contributor commit share (flags > 85–90% single-author concentration)
- **Maturity & Release Discipline**: Repository age, total releases, whether
  releases reached `v1.0.0+`, and time since last release / push
- **Engineering Hygiene**: Presence of CI workflows (`.github/workflows`),
  `SECURITY.md` disclosure policy, and repository archival/disabled status

If offline, evaluate these signals manually using
[references/trust-vs-hobby-signals.md](./references/trust-vs-hobby-signals.md).

---

## Step 2: Check Hobby-Project & Abandonware Red Flags

Inspect the repository against the signal matrix in
[references/trust-vs-hobby-signals.md](./references/trust-vs-hobby-signals.md)
and [references/maintainer-due-diligence.md](./references/maintainer-due-diligence.md).

**Immediate Hobby / Low-Trust Red Flags:**
- **Weekend Burst Pattern**: Created in a short commit burst followed by months
  of silence and zero follow-up releases.
- **Eternal `v0.0.x` / `v0.1.x` Prototype**: No stable `v1.0.0` release, no
  changelog, or README explicitly states *"WIP"*, *"experimental"*, or *"built
  for my personal project"*.
- **No Engineering Safety Net**: No CI workflow, no automated tests, and no
  `SECURITY.md` or security contact.
- **Bus Factor = 1 on Critical Scope**: Personal account with 1 contributor
  owning > 90% of commits on complex or security-sensitive functionality
  (crypto, auth, networking, parsing, database drivers).
- **Vanity Stars Without Maintenance**: High star count (e.g., from a viral
  blog/HN post) paired with ignored bug reports, piled-up unreviewed PRs, and
  no recent releases.

---

## Step 3: Assign the Trust & Maturity Tier

Classify every evaluated dependency into one of four tiers:

| Tier | Profile | Mission-Critical Policy |
| :--- | :--- | :--- |
| **`PRODUCTION_GRADE`** | Foundation or established org backing, bus factor >= 3, active releases (`>= v1.0.0`), passing CI, `SECURITY.md`, responsive triage | **Approved** for core & security-critical paths |
| **`COMMUNITY_MATURE`** | Active multi-maintainer community (bus factor >= 2), proven release discipline, CI & tests, responsive security fixes | **Approved**; pin exact version & monitor advisories |
| **`EARLY_STAGE`** | Active and promising, but young (< 12 mo), pre-1.0, or small maintainer team (bus factor 1–2) | **Conditional only** — run `../library-selection/scripts/benchmark_peers.py` against [category-leaders.md](../library-selection/references/category-leaders.md) first; adopt only if no `PRODUCTION_GRADE` peer exists, wrap behind an adapter, set 6-month review |
| **`HOBBY_OR_UNMAINTAINED`** | Personal weekend project, single-author burst + silence, no CI/tests, archived, or ignored issues/CVEs | **REJECT** for mission-critical software; run `../library-selection/scripts/benchmark_peers.py` to recommend the proven mainstream industry standard (or stdlib) |

See [examples/sample-trust-verdicts.md](./examples/sample-trust-verdicts.md) for
worked evaluations.
