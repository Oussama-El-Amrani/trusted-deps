# Maintainer Due Diligence & Ownership Risk

For security-sensitive or core infrastructure dependencies (auth, cryptography,
HTTP/TLS, serialization, database drivers, payment SDKs), perform these extra
due-diligence checks:

## 1. Check OpenSSF Scorecard

Query the OpenSSF Scorecard API (if available) for automated supply-chain and
maintenance posture:

```bash
curl -s "https://api.securityscorecards.dev/projects/github.com/<owner>/<repo>"
```

Key checks to inspect:
- `Maintained` (commit/issue activity in last 90 days)
- `Code-Review` (are changes reviewed before merging to `main`?)
- `Branch-Protection` & `Dangerous-Workflow`
- `Security-Policy` (`SECURITY.md`)
- `Signed-Releases` / `Pinned-Dependencies`

## 2. Hostile Maintainer Takeover Signals

Even previously trusted libraries can be compromised when a burnt-out solo
maintainer hands off publish rights to a stranger. Watch for:

- Sudden addition of an unknown maintainer with no prior commit history on the
  repo.
- Newly added `preinstall`/`postinstall` scripts or obfuscated/minified code
  appearing in a minor/patch release.
- Registry package contents diverging from the tagged GitHub source tree.

## 3. Funding & Longevity Signals

- Prefer projects with **institutional sustainability**: foundation hosting
  (CNCF, Apache, OpenJS, Rust/Go/Python orgs), corporate engineering teams, or
  transparent multi-sponsor funding.
- Avoid critical production reliance on a complex framework maintained by a
  single unpaid developer showing visible burnout in issue threads.
