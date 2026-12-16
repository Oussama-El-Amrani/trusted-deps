# Example: Dependency Trust & Maturity Verdicts

## Example A — `PRODUCTION_GRADE` (`google/uuid`)

- **Ownership**: Organization (`google`)
- **Age & Releases**: > 8 years old, SemVer `v1.6.0`, stable API
- **Bus Factor**: Multiple Google & community contributors; low single-person
  abandonment risk
- **Hygiene**: CI workflows active, tests present, `SECURITY.md` / Google VRP
- **Verdict**: **`PRODUCTION_GRADE`** — Trusted for mission-critical production
  use.

---

## Example B — `HOBBY_OR_UNMAINTAINED` (`jdoe/super-fast-json-orm`)

- **Ownership**: Personal user account (`User`), 1 contributor (100% of commits)
- **Age & Releases**: Created 14 months ago; 12 commits in a single weekend,
  zero commits since; stuck on `v0.0.3`
- **Hygiene**: No `.github/workflows` CI, no `SECURITY.md`, 18 open bug reports
  with 0 maintainer replies
- **README Signal**: *"Built this over the weekend for a side project — WIP!"*
- **Verdict**: **`HOBBY_OR_UNMAINTAINED`** — **REJECT** for mission-critical
  software. Select a vetted `PRODUCTION_GRADE` or `COMMUNITY_MATURE`
  alternative via `library-selection`.
