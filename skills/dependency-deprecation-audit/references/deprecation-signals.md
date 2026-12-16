# Deprecation & Abandonment Signals

Not every abandoned library sets an official deprecation flag. Check both
**explicit** and **implicit** signals.

## 1. Explicit Deprecation Signals (Immediate `DEPRECATED`)

| Ecosystem | Explicit Signal |
| :--- | :--- |
| **npm** | `deprecated` field non-empty in registry metadata (`npm view <pkg> deprecated`) |
| **PyPI** | Release marked `yanked: true` or classifier `Development Status :: 7 - Inactive` |
| **crates.io** | Release marked `yanked: true`, or crate README/description announces deprecation |
| **Go** | `// Deprecated:` doc comment on package/module on pkg.go.dev, or `retract` directives in `go.mod` |
| **Maven** | `<relocation>` block in artifact `.pom` pointing to a new `groupId:artifactId` |
| **GitHub / GitLab** | Repository marked `archived: true` (read-only) or README banner states "UNMAINTAINED / ARCHIVED / SEEKING MAINTAINERS" |

## 2. Implicit Abandonment Signals (`STALE_REVIEW`)

Flag a package for manual maintenance review when **two or more** of the
following occur:

- **Release Staleness**: No release in > 18 months (`540` days) **and** no
  commits on the default branch in > 12 months (`365` days).
- **Unaddressed Security/Bug Backlog**: Open PRs with bug fixes or dependency
  bumps sitting unreviewed for > 6 months.
- **Broken CI / Runtime Drift**: CI pipelines failing or targeting EOL runtimes
  (e.g., Node < 20, Python < 3.10, Go < 1.22, Java < 17).
- **Bus-Factor Collapse**: Primary maintainer explicitly stepped down or
  disappeared with no co-maintainer having publish rights on the registry.

## 3. Distinguishing "Stable / Feature-Complete" from "Abandoned"

Some mission-critical libraries (e.g., small RFC parsers, UUID utilities, math
primitives) are legitimately **feature-complete** and rarely need new commits.
A quiet package is **`HEALTHY`** (not abandoned) only if ALL of these hold:

1. Zero open critical/high CVEs and zero dependency-security debt (ideally 0
   transitive dependencies).
2. Builds and passes tests cleanly on current LTS runtimes.
3. Maintainer/organization is still reachable and has a track record of
   responding to security disclosures.
