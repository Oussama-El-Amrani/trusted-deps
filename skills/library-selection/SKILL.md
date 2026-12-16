---
name: library-selection
description: >-
  Mission-critical library and package selection framework for AI agents.
  Use whenever evaluating, comparing, recommending, or adding a third-party
  library, package, SDK, or framework across Go, JavaScript/TypeScript, Python,
  Rust, or Java. Enforces stdlib-first discipline, hard-gate disqualifiers
  (permissive-only licensing, zero unpatched critical CVEs, active maintenance,
  non-deprecated status), supply-chain security checks, and automated registry
  auditing before approving any dependency.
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

## Step 2: Run the Automated Package Audit

Run the bundled zero-dependency audit script against each candidate package to
collect live registry metadata, deprecation flags, GitHub repository health,
and OSV.dev vulnerabilities:

```bash
python3 scripts/audit_package.py --ecosystem <go|npm|pypi|crates|maven> --package <name> [--github owner/repo] [--json]
```

If network access is unavailable in the current environment, fall back to the
ecosystem-specific local inspection commands in
[references/ecosystems.md](./references/ecosystems.md) and explicitly flag any
unverified signals to the user.

---

## Step 3: Apply Hard-Gate Disqualifiers (Instant REJECT)

A candidate is **immediately REJECTED** if **any** of the following is true:

| Gate | Disqualifier Condition |
| :--- | :--- |
| **License (Permissive Only)** | License is NOT a strict permissive OSI license (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Unlicense`). Auto-reject `GPL`, `AGPL`, `LGPL`, `MPL`, `SSPL`, `BSL`, `Elastic-2.0`, source-available, proprietary, or missing/unclear licenses. Verify via `../license-compliance/scripts/check_license.py`. |
| **Deprecation / Archival** | Package is marked deprecated, yanked, retracted, or its source repository is archived / read-only. |
| **Unpatched Critical/High CVEs** | Open, unpatched `CRITICAL` or `HIGH` CVEs in OSV/NVD with no fixed release or viable mitigation. |
| **Abandonment** | No commits or releases for > 18 months **and** unaddressed security issues or incompatibility with current LTS runtimes (unless the library is explicitly declared feature-complete, zero-dependency, and stable). |
| **Supply-Chain Red Flags** | Evidence of typosquatting, obfuscated install scripts (`postinstall` executing remote code), unverifiable source repository, or recent hostile maintainer takeover. |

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
