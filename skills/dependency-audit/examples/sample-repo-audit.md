# Example: Existing Dependency Audit Report

- **Repository**: `payments-gateway-service`
- **Audit Date**: `2026-12-16`
- **Audited Manifests**: `go.mod`, `web/package.json`
- **Overall Risk Posture**: `CRITICAL`

## 1. Executive Summary

| Severity | Count | Key Themes |
| :---: | :---: | :--- |
| **P0 (Critical)** | `1` | Forbidden `AGPL-3.0-only` transitive license in PDF generator |
| **P1 (High)** | `3` | Deprecated `moment` in prod; unpinned `*` version; hobby YAML parser on critical path |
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
| `jdoe/fast-yaml` | go | Peer Benchmark (`HOBBY_OR_NICHE_CHOICE`) | Personal repo, bus factor = 1, no `SECURITY.md` on critical config path | Migrate to `go.yaml.in/yaml/v4` or `sigs.k8s.io/yaml` |

### P2 — Medium
| Package | Ecosystem | Category | Evidence | Recommended Fix |
| :--- | :--- | :--- | :--- | :--- |
| `axios` + `node-fetch` | npm | Overlap | Two HTTP clients for identical REST calls on Node 22 | Consolidate on native `fetch` and remove both packages |
| `jest` | npm | Dev-in-Prod | Test runner declared in `dependencies` instead of `devDependencies` | Move to `devDependencies` |

---

## 3. Category Peer Benchmark & Standard Recommendations

| Current Library | Category | Trust/Adoption Score | Top Industry Standard(s) | Why Switch (Evidence) | Migration Effort |
| :--- | :--- | :---: | :--- | :--- | :---: |
| `jdoe/fast-yaml` | YAML parser (Go) | `34/100` (`HOBBY_OR_UNMAINTAINED`) | `go.yaml.in/yaml/v4` (`91/100`), `sigs.k8s.io/yaml` (`92/100`) | Personal repo, bus factor = 1, no `SECURITY.md`, +58 pts gap vs Kubernetes/Go standard | `Low` |
| `moment@2.30.1` | Date/Time (JS) | `42/100` (`COMMUNITY_MATURE`, deprecated) | Native `Intl.DateTimeFormat`, `date-fns` (`94/100`) | Officially in legacy maintenance mode; tree-shakeable `date-fns` / stdlib has active maintenance | `Med` |
