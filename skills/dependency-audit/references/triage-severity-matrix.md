# Audit Triage Severity Matrix (P0–P3)

Assign a severity to every audit finding so engineering teams can remediate in
strict risk order.

| Severity | SLA Target | Qualifying Conditions | Required Action |
| :---: | :--- | :--- | :--- |
| **`P0` Critical** | Immediate / 24–72h (Release Blocker) | • Reachable `CRITICAL`/`HIGH` CVE with no mitigation<br>• Any forbidden license (`GPL`, `AGPL`, `LGPL`, `MPL`, `BUSL-1.1`, `SSPL-1.0`, `Elastic-2.0`, `Commons-Clause`, proprietary, `UNLICENSED`) in production<br>• Confirmed typosquatting / slopsquatting / malicious install hook / `http://` dependency URL<br>• `CRITICAL_EOL` dependency (deprecated/archived + open CVE) | Block release or hotfix immediately. Patch, isolate, or replace via `library-selection`. |
| **`P1` High** | Current Sprint (<= 14 days) | • Deprecated, yanked, relocated, or archived production package (no active CVE yet)<br>• **Hobby / single-maintainer (`HOBBY_OR_NICHE_CHOICE`) library on a mission-critical path despite a clear mainstream `PRODUCTION_GRADE` standard**<br>• Missing lockfile in a production deployable<br>• Unpinned floating wildcard (`*`, `latest`, unbounded `>=`), mutable git branch/tag, or `--extra-index-url` dependency confusion<br>• `HIGH` CVE in non-critical/mitigated path | Pin exact version + lockfile; schedule strangler-fig migration to the benchmarked industry standard. |
| **`P2` Medium** | Next 1–2 Sprints (<= 30–60 days) | • **Hobby/niche library on a non-critical path (`HOBBY_OR_NICHE_CHOICE`) or viable package where a significantly stronger mainstream standard exists (`BETTER_STANDARD_EXISTS`)**<br>• Unused production dependencies<br>• Overlapping libraries solving the same concern (e.g., two HTTP clients or loggers)<br>• Duplicate major versions in lockfile<br>• Dev/test dependencies leaking into production manifest<br>• N-2+ major-version lag or EOL runtime anchor<br>• Missing CI SBOM or automated advisory scanning | Migrate to mainstream standard where justified, prune unused deps, consolidate overlapping libraries, move dev deps, enable CI gates. |
| **`P3` Low** | Opportunistic / Quarterly | • Minor/patch version drift without security impact<br>• Quiet/stale package (> 18 mo) that is verified stable & CVE-free<br>• Minor lockfile hygiene or metadata warnings | Track in quarterly maintenance review. |

## Waiver / Exception Policy

A `P0` or `P1` finding may only be deferred if **all** of the following are
recorded in writing:
1. Compensating control (e.g., vulnerable code path proven unreachable via call
   graph, network isolation, or feature disabled).
2. Named engineering owner.
3. Hard expiration date (max 30 days for `P0`, 90 days for `P1`).
