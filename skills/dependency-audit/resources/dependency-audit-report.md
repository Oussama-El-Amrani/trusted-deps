# Existing Dependency Audit Report

- **Repository**: `<repo-name>`
- **Audit Date**: `YYYY-MM-DD`
- **Audited Manifests**: `<list of manifests>`
- **Overall Risk Posture**: `CRITICAL` | `HIGH` | `MODERATE` | `HEALTHY`

## 1. Executive Summary

| Severity | Count | Key Themes |
| :---: | :---: | :--- |
| **P0 (Critical)** | `0` | |
| **P1 (High)** | `0` | |
| **P2 (Medium)** | `0` | |
| **P3 (Low)** | `0` | |

- **Lockfile & Pinning Health**: `PASS` / `ISSUES FOUND`
- **Permissive-Only License Compliance**: `PASS` / `VIOLATIONS FOUND`
- **OSV / CVE Status**: `<count> direct, <count> transitive`
- **SBOM Readiness**: `READY` / `MISSING`

---

## 2. Prioritized Findings & Remediation Backlog

### P0 — Critical (Immediate Action Required)
| Package | Ecosystem | Category | Evidence | Recommended Fix |
| :--- | :--- | :--- | :--- | :--- |
| | | | | |

### P1 — High (Fix This Sprint)
| Package | Ecosystem | Category | Evidence | Recommended Fix |
| :--- | :--- | :--- | :--- | :--- |
| | | | | |

### P2 — Medium (Planned Backlog)
| Package | Ecosystem | Category | Evidence | Recommended Fix |
| :--- | :--- | :--- | :--- | :--- |
| | | | | |

### P3 — Low (Quarterly Hygiene)
| Package | Ecosystem | Category | Evidence | Recommended Fix |
| :--- | :--- | :--- | :--- | :--- |
| | | | | |

---

## 3. Category Peer Benchmark & Standard Recommendations

| Current Library | Category | Trust/Adoption Score | Top Industry Standard(s) | Why Switch (Evidence) | Migration Effort |
| :--- | :--- | :---: | :--- | :--- | :---: |
| | | `XX/100` (`TIER`) | | | `Low` / `Med` / `High` |

---

## 4. Overlap, Bloat & Hygiene Summary

- **Overlapping Libraries Detected**: _e.g., `axios` + `node-fetch` -> standardize on native `fetch`._
- **Unused Dependencies to Prune**: _List packages._
- **Dev-in-Prod Leaks**: _List packages to move to devDependencies._

---

## 5. Recommended Next Actions (Ordered)

1. _Immediate P0 fix / security patch / license removal_
2. _Lockfile & pinning hardening_
3. _Consolidation & deprecation migrations (via `dependency-deprecation-audit` + `library-selection`)_
4. _CI/CD guardrails (OSV-Scanner + permissive license allowlist + CycloneDX SBOM)_
