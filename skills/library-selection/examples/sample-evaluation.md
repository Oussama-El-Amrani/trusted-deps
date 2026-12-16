# Example: Mission-Critical Library Evaluations

## Example A — APPROVED (`APPROVED`, 92/100)

- **Candidate**: `go:github.com/google/uuid@v1.6.0`
- **Stdlib Gate**: Go stdlib does not include RFC 4122/9562 UUID generation.
- **Hard Gates**:
  - **License**: `BSD-3-Clause` -> **PASS** (Permissive allowlist)
  - **Deprecation**: Not deprecated, repo active -> **PASS**
  - **CVEs (OSV)**: 0 open CVEs -> **PASS**
  - **Supply Chain**: Google-maintained, 0 transitive dependencies -> **PASS**
- **Scorecard**:
  - Maintainability & Longevity: `28/30` (v1.x SemVer, stable, CI on supported Go releases)
  - Security & Supply Chain: `30/30` (0 transitive deps, Go sumdb verified, 0 CVEs)
  - Support & Bus Factor: `16/20` (Google org, multiple maintainers, `SECURITY.md`)
  - Operational Fit & Exit Strategy: `18/20` (Tiny API surface, easy to replace)
- **Verdict**: **APPROVED (92/100)** — Pin `v1.6.0` in `go.mod` + `go.sum`.

---

## Example B — REJECTED (`REJECTED`, Hard-Gate Failure)

- **Candidate**: `npm:moment@2.30.1`
- **Hard Gates**:
  - **License**: `MIT` -> **PASS**
  - **Deprecation / Maintenance**: Officially in maintenance mode / legacy status (recommends migrating to `Temporal`, `date-fns`, or `Luxon`) -> **FAIL**
- **Verdict**: **REJECTED (Hard-Gate Failure)** — Do not introduce into new mission-critical services. Use native `Intl.DateTimeFormat` / `Temporal` or a modern, actively maintained permissive alternative.

---

## Example C — REJECTED (`REJECTED`, License Hard-Gate Failure)

- **Candidate**: `pypi:example-agpl-lib@3.2.0`
- **Hard Gates**:
  - **License**: `AGPL-3.0-only` -> **FAIL** (Strong copyleft; violates Permissive-Only policy)
- **Verdict**: **REJECTED (Hard-Gate Failure)** — License incompatible with permissive-only mission-critical policy.
