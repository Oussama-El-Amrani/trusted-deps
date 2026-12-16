---
name: library-selection
description: >-
  Mission-critical library and package selection framework for AI agents.
  Use BEFORE recommending, adding, or running install commands (npm install,
  pnpm add, yarn add, pip install, uv add, poetry add, go get, cargo add, or
  editing go.mod/package.json/pyproject.toml/Cargo.toml/pom.xml/build.gradle)
  for any third-party library, package, SDK, or framework. Enforces
  stdlib-first discipline, fail-closed hard-gate disqualifiers (permissive-only
  licensing, zero unpatched CVEs, active maintenance, non-deprecated status,
  production-grade maintainer trust), and automated registry auditing.
---

# Mission-Critical Library Selection

Every third-party dependency added to mission-critical software is a long-term
liability: you inherit its bugs, security surface, license obligations, and
maintenance trajectory. Follow this workflow strictly before recommending or
installing any package.

## Companion Skills

- For deep SPDX license verification and transitive license audits, load
  [license-compliance](../license-compliance/SKILL.md).
- For auditing existing dependencies for deprecation, EOL, or archival risk,
  load [dependency-deprecation-audit](../dependency-deprecation-audit/SKILL.md).
- For verifying whether a library is truly production-maintained vs a hobby or
  weekend project, load [dependency-trust](../dependency-trust/SKILL.md).

---

## Step 1: Standard-Library & Build-vs-Buy Gate

Before evaluating any external package, answer:

1. **Can the language standard library solve this cleanly?**
   If yes, **do not add a dependency**.
2. **Is the needed logic < 50 lines of straightforward, well-tested code?**
   If yes, write and test it locally instead of taking on supply-chain risk.
3. **Is an already-approved dependency in the project capable of handling this?**
   Reuse existing vetted libraries before introducing a new vendor.

Proceed to Step 2 only if an external package is clearly justified.

---

## Step 2: Run the Automated Package & Trust Audits

Run both bundled zero-dependency audit scripts (using `<skill-dir>` as the
path where the skill is installed) to collect live registry metadata,
deprecation flags, OSV.dev vulnerabilities, and maintainer trust tier:

```bash
python3 <library-selection-dir>/scripts/audit_package.py --ecosystem <go|npm|pypi|crates|maven> --package <name> [--github owner/repo] [--json]
python3 <dependency-trust-dir>/scripts/check_trust.py --repo <owner/repo> [--json]
# Benchmark against the top 3-5 competing category leaders (see references/category-leaders.md)
python3 <library-selection-dir>/scripts/benchmark_peers.py --ecosystem <go|npm|pypi|crates|maven> --current <name> --peers <peer1,peer2,peer3> --category "<category>" [--json]
```

Always compare any candidate against the proven category leaders in
[references/category-leaders.md](./references/category-leaders.md) using
`benchmark_peers.py`. If `benchmark_peers.py` flags `HOBBY_OR_NICHE_CHOICE`
(exit `1`) or `BETTER_STANDARD_EXISTS` (exit `2`), default to recommending the
higher-trust, widely adopted industry standard unless the user has a documented
architectural reason to pick a niche alternative.

**Fail-Closed Rule (No Rationalization):**
- Exit codes are unified: `0` = verified clean, `1` = `REJECT`, `2` = `REVIEW`,
  `3` = `ERROR` (offline / API failure / 404).
- If a script exits `3` (network unavailable, rate-limited, or package not
  found), **do NOT treat the package as passing**. Fall back to local
  ecosystem inspection in [references/ecosystems.md](./references/ecosystems.md),
  explicitly mark unverified gates as `UNVERIFIED`, and require explicit user
  sign-off before installing.
- Never bypass these gates because a package is "small", "popular", or
  "dev-only".

---

## Step 3: Apply Hard-Gate Disqualifiers (Instant REJECT)

A candidate is **immediately REJECTED** if **any** of the following is true:

| Gate | Disqualifier Condition |
| :--- | :--- |
| **License (Permissive Only)** | License is NOT in the strict 12-license permissive allowlist (`MIT`, `MIT-0`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `BSD-3-Clause-Clear`, `ISC`, `0BSD`, `Unlicense`, `CC0-1.0`, `Zlib`, `BSL-1.0` Boost Software License). Auto-reject `GPL`, `AGPL`, `LGPL`, `MPL`, `SSPL`, `BUSL-1.1` (Business Source License), `Elastic-2.0`, `Commons-Clause`, source-available, proprietary, or missing/unclear licenses. Verify via `../license-compliance/scripts/check_license.py`. |
| **Deprecation / Archival** | Package is marked deprecated, yanked, retracted, relocated, or its source repository is archived / read-only. |
| **Hobby / Unmaintained** | `check_trust.py` classifies repository as `HOBBY_OR_UNMAINTAINED` (weekend burst + silence, single-author personal repo with no CI/tests, or archived). |
| **Unpatched Vulnerabilities** | Open, unpatched CVEs in OSV/NVD for the target version with no fixed release or verified non-reachability. |
| **Supply-Chain Red Flags** | Evidence of typosquatting or slopsquatting (brand-new < 90d package or AI-hallucinated name), suspicious install/build hooks (`preinstall`/`postinstall`/`prepare`, opaque `build.rs`, native `.node`/`.so`/`.wasm` blobs), `--extra-index-url` dependency confusion, or hostile maintainer takeover. |

Never override a hard-gate failure silently. If a user insists on a rejected
package, document the exact risk and require explicit written sign-off.

---

## Step 4: Evaluate Supply-Chain, Maintainability & Support

For candidates passing all hard gates, score them out of **100 points** using
[references/scoring-rubric.md](./references/scoring-rubric.md) and verify
supply-chain posture using
[references/supply-chain-security.md](./references/supply-chain-security.md):

1. **Maintainability & Longevity (30 pts)** — Release cadence, issue/PR
   responsiveness, semantic versioning discipline, changelog quality, runtime
   LTS support.
2. **Security & Supply Chain (30 pts)** — CVE history & patch turnaround time,
   transitive dependency count (bloat), SBOM/provenance (SLSA, signed tags,
   checksums), maintainer reputation.
3. **Support & Bus Factor (20 pts)** — Organization/foundation backing (CNCF,
   Apache, Linux Foundation, reputable company) vs single maintainer, active
   contributors, documentation quality, LTS/security policy (`SECURITY.md`).
4. **Operational Fit & Exit Strategy (20 pts)** — API stability, test coverage,
   performance/footprint, ease of wrapping behind an internal interface/adapter
   for future replacement.

### Verdict Thresholds

- **80–100 — APPROVED**: Safe for mission-critical production use.
- **65–79 — CONDITIONAL**: Acceptable only with documented mitigations (e.g.,
  pin exact version + hash, isolate behind an adapter interface, monitor CVEs).
- **< 65 — REJECTED**: Do not adopt; select an alternative or build in-house.

---

## Step 5: Produce the Decision Output

Present the recommendation concisely using the template in
[resources/library-evaluation-adr.md](./resources/library-evaluation-adr.md).
See [examples/sample-evaluation.md](./examples/sample-evaluation.md) for a
worked example.

Every recommendation **must** include:
- **Verdict** (`APPROVED`, `CONDITIONAL`, or `REJECTED`) and total score
- **Hard-gate check results** (License SPDX, Deprecation, CVEs, Supply Chain)
- **Key risks & mitigations** (pinning strategy, adapter boundary, SBOM note)
- **Exact version / constraint** to pin (never unpinned `latest` or `*`)
