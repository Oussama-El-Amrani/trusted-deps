# Mission-Critical Library Scoring Rubric (0–100)

Use this rubric **only after** a candidate passes all Hard-Gate Disqualifiers
in `SKILL.md`.

## 1. Maintainability & Longevity (30 Points)

| Criterion | Max Pts | Full Marks | Partial Marks | Zero Marks |
| :--- | :---: | :--- | :--- | :--- |
| **Release & Commit Vitality** | 10 | Regular releases within last 6 months (or proven feature-complete stability with active security response) | Release within 6–12 months, slow triage | Stale > 12 months with open bugs/PR backlog |
| **SemVer & Stability Discipline** | 10 | Strict SemVer (`>= v1.0.0`), clear `CHANGELOG.md`, documented deprecation windows | Pre-1.0 (`v0.x`) with stable API and changelog | Frequent undocumented breaking changes |
| **Runtime & Ecosystem Compatibility** | 10 | Explicitly tested in CI against current & previous LTS runtimes | Supports current runtime only | Fails or untested on current LTS runtime |

## 2. Security & Supply Chain (30 Points)

| Criterion | Max Pts | Full Marks | Partial Marks | Zero Marks |
| :--- | :---: | :--- | :--- | :--- |
| **CVE Track Record & Patch Velocity** | 10 | Zero CVEs, or historical CVEs patched within 7–14 days with advisories | Historical CVEs patched within 30 days | Slow/ignored security fixes (> 30 days) |
| **Transitive Dependency Footprint** | 10 | 0–5 minimal, well-vetted transitive dependencies | 6–25 transitive dependencies, all clean | Bloated dependency tree (> 25) or deeply nested unmaintained sub-deps |
| **Provenance & Build Integrity** | 10 | Signed releases/provenance (SLSA, Sigstore, npm provenance, Go sumdb, reproducible builds) + clean CI | Reproducible source-to-registry mapping, active CI | Opaque build artifacts, binary blobs, or no CI visibility |

## 3. Support & Bus Factor (20 Points)

| Criterion | Max Pts | Full Marks | Partial Marks | Zero Marks |
| :--- | :---: | :--- | :--- | :--- |
| **Governance & Bus Factor** | 10 | Backed by foundation (CNCF, Apache, LF) or organization with >= 3 active maintainers | 2 active maintainers or strong community | Single maintainer with no succession plan |
| **Documentation & Security Policy** | 10 | Comprehensive API docs, migration guides, `SECURITY.md` with private disclosure channel | Good README & docs, no `SECURITY.md` | Sparse/outdated docs, no security contact |

## 4. Operational Fit & Exit Strategy (20 Points)

| Criterion | Max Pts | Full Marks | Partial Marks | Zero Marks |
| :--- | :---: | :--- | :--- | :--- |
| **Test Coverage & Production Adoption** | 10 | High automated test coverage, fuzz/race testing where applicable, wide production adoption | Moderate tests & adoption | Minimal tests, experimental/niche adoption |
| **Replaceability & Lock-in Resistance** | 10 | Idiomatic, narrow surface area; trivial to wrap behind an internal interface/adapter | Moderate coupling; wrappable with effort | Invasive framework lock-in across the codebase |

---

## Decision Thresholds

| Score | Verdict | Required Action |
| :---: | :--- | :--- |
| **80–100** | **APPROVED** | Pin exact version + lockfile hash; add to SBOM. |
| **65–79** | **CONDITIONAL** | Require architectural isolation (adapter/wrapper), explicit owner, and 6-month review date. |
| **0–64** | **REJECTED** | Do not adopt. Evaluate alternative or implement minimal subset in-house. |
