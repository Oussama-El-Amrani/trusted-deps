# Library Adoption Decision Record (ADR)

- **Date**: YYYY-MM-DD
- **Candidate Package**: `<ecosystem>:<package>@<version>`
- **Repository**: `<url>`
- **Verdict**: `APPROVED` | `CONDITIONAL` | `REJECTED`
- **Total Score**: `XX / 100`

## 1. Context & Build-vs-Buy Justification

- **Problem Solved**: _Why is this needed?_
- **Standard Library / In-House Check**: _Why couldn't stdlib or a small internal module solve this?_
- **Alternatives Considered**: _List 1–2 alternatives and why they were not chosen._

## 2. Hard-Gate Verification

| Gate | Status | Evidence |
| :--- | :---: | :--- |
| Permissive License Only | PASS / FAIL | `<SPDX ID>` (verified direct + transitive) |
| Non-Deprecated / Active Repo | PASS / FAIL | Registry flag, repo archived status, last release date |
| Zero Unpatched Critical/High CVEs | PASS / FAIL | OSV.dev / native audit output |
| Supply-Chain Integrity | PASS / FAIL | Maintainer count, provenance, install scripts |

## 3. Weighted Scorecard

| Category | Score | Notes |
| :--- | :---: | :--- |
| Maintainability & Longevity (30) | `XX/30` | |
| Security & Supply Chain (30) | `XX/30` | |
| Support & Bus Factor (20) | `XX/20` | |
| Operational Fit & Exit Strategy (20) | `XX/20` | |
| **Total** | **`XX/100`** | |

## 4. Mitigations & Operational Plan

- **Pinning Strategy**: Exact version `<version>` locked via `<lockfile>`.
- **Isolation Boundary**: _Wrap behind internal interface? Yes/No + path._
- **SBOM & Monitoring**: Included in CI SBOM and vulnerability scanner.
- **Review Date**: _YYYY-MM-DD (required for `CONDITIONAL` verdicts)._
