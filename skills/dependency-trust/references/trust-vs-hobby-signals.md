# Production-Grade vs. Hobby Project Signal Matrix

Use this matrix to distinguish genuinely maintained engineering dependencies
from hobby projects, viral prototypes, and silent abandonware.

| Signal | Production-Grade / Trusted | Community-Mature | Early-Stage (Caution) | Hobby / Weekend / Abandonware (REJECT) |
| :--- | :--- | :--- | :--- | :--- |
| **Ownership** | Neutral foundation (CNCF, Apache, LF) or established engineering org | Well-known community org or vetted multi-maintainer team | Small org or reputable solo maintainer | Personal account with no co-maintainers or governance |
| **Bus Factor (12 mo)** | >= 3 active maintainers with commit & release rights | 2+ active maintainers; healthy PR review culture | 1–2 maintainers; top author > 80% of commits | 1 author (> 95% of commits); no succession plan |
| **Commit Pattern** | Steady maintenance & security updates over years | Consistent releases & bug fixes across quarters | Active recent development (< 12 months old) | Single short burst of commits then silence ("weekend project") |
| **Release Discipline** | SemVer `>= v1.0.0`, signed tags/provenance, `CHANGELOG.md` | Clear SemVer releases & release notes | `v0.x` with frequent breaking changes | Zero tagged releases, or stuck on `v0.0.1` / `v0.1.0` |
| **CI & Testing** | Automated CI on multiple LTS runtimes, unit + integration + fuzz/race tests | Automated CI & solid unit test suite | Basic CI / partial tests | No CI workflows, no tests, or permanently red CI badge |
| **Security Posture** | `SECURITY.md`, private advisory reporting, fast CVE turnaround (< 14d) | Clear security contact, responsive to CVEs | Informal issue-based reporting | No security policy; open security issues ignored |
| **Issue & PR Triage** | Issues triaged promptly; PRs reviewed or clearly declined | Reasonable response times (days to weeks) | Maintainer active but backlogged | Dozens of unaddressed bug reports / open fix PRs rotting for months |
| **Adoption Signal** | Wide real-world production usage, high dependent count, mature ecosystem | Strong real dependents & community discussions | Growing early adopters | High stars from a viral post, but near-zero real production dependents |

## The "Feature-Complete Utility" Exception

A small, zero-dependency, single-purpose library (e.g., an RFC parser, UUID
generator, or math helper) may legitimately have **low recent commit volume**
without being a hobby project. It qualifies as **`COMMUNITY_MATURE`** only if:

1. It is `>= v1.0.0` with a clean history of prior releases and tests.
2. It has **zero** open critical/high CVEs and **zero** transitive dependency
   bloat.
3. It builds and passes tests cleanly on current LTS runtimes.
4. The maintainer/org is reachable and responds to security reports.
