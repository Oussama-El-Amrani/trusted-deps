# Example: Existing Dependency Audit Report

- **Repository**: `payments-gateway-service`
- **Audit Date**: `2026-12-16`
- **Audited Manifests**: `go.mod`, `web/package.json`
- **Overall Risk Posture**: `CRITICAL`

## 1. Executive Summary

| Severity | Count | Key Themes |
| :---: | :---: | :--- |
| **P0 (Critical)** | `1` | Forbidden `AGPL-3.0-only` transitive license in PDF generator |
| **P1 (High)** | `2` | Deprecated `moment` in production; unpinned `*` version in `web/package.json` |
| **P2 (Medium)** | `2` | Overlapping HTTP clients (`axios` + `node-fetch`); `jest` listed in `dependencies` |
| **P3 (Low)** | `1` | Minor version drift on `uuid` |

## 2. Prioritized Findings

### P0 — Critical
| Package | Ecosystem | Category | Evidence | Recommended Fix |
| :--- | :--- | :--- | :--- | :--- |
| `pdf-render-legacy` | npm | License | `AGPL-3.0-only` violates permissive-only policy | Replace immediately with vetted `MIT`/`Apache-2.0` alternative via `library-selection` |

### P1 — High
| Package | Ecosystem | Category | Evidence | Recommended Fix |
| :--- | :--- | :--- | :--- | :--- |
| `moment@2.30.1` | npm | Deprecation | Officially in legacy/maintenance mode | Wrap behind date formatter helper and migrate to native `Intl.DateTimeFormat` or `date-fns` |
| `internal-utils@*` | npm | Pinning | Floating `*` constraint allows unreviewed breaking/malicious updates | Pin exact version and commit `package-lock.json` |

### P2 — Medium
| Package | Ecosystem | Category | Evidence | Recommended Fix |
| :--- | :--- | :--- | :--- | :--- |
| `axios` + `node-fetch` | npm | Overlap | Two HTTP clients for identical REST calls on Node 22 | Consolidate on native `fetch` and remove both packages |
| `jest` | npm | Dev-in-Prod | Test runner declared in `dependencies` instead of `devDependencies` | Move to `devDependencies` |
