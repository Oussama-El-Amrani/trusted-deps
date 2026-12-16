---
name: dependency-audit
description: >-
  Comprehensive existing-codebase dependency audit orchestrator for
  mission-critical software. Use whenever auditing a repository's current
  libraries and manifests (go.mod, package.json, pyproject.toml,
  requirements.txt, Cargo.toml, pom.xml, build.gradle) for CVEs, supply-chain
  risk, permissive-only license compliance, deprecation, major-version lag,
  lockfile/pinning hygiene, unused or duplicate/overlapping dependencies, and
  SBOM readiness. Composes license-compliance, dependency-deprecation-audit,
  and library-selection to produce a prioritized P0-P3 risk report and
  remediation backlog.
---

# Mission-Critical Existing Dependency Audit

Use this skill to perform a complete, repeatable health audit of all
third-party libraries already used in an existing repository.

## Orchestrated Companion Skills

This skill coordinates the full mission-critical skill suite:
- **Licenses**: Invoke [license-compliance](../license-compliance/SKILL.md) to
  validate direct and transitive SPDX licenses against the strict
  permissive-only allowlist.
- **Deprecation & EOL**: Invoke
  [dependency-deprecation-audit](../dependency-deprecation-audit/SKILL.md) to
  detect archived repos, deprecated/yanked packages, and plan strangler-fig
  migrations.
- **Trust & Maintainer Credibility**: Invoke
  [dependency-trust](../dependency-trust/SKILL.md) to separate
  production-maintained libraries from hobby/weekend projects and single-author
  abandonware.
- **CI/CD & Container Supply Chain**: Invoke
  [ci-supply-chain](../ci-supply-chain/SKILL.md) for `.github/workflows` /
  `.gitlab-ci.yml` / `Makefile`, and
  [container-supply-chain](../container-supply-chain/SKILL.md) for
  `Dockerfile*` / `docker-compose*.yml`.
- **Replacements**: Invoke [library-selection](../library-selection/SKILL.md)
  whenever a P0/P1 finding requires choosing a replacement library.

---

## Step 1: Discover Manifests & Run Automated Repo Scan

Run the bundled zero-dependency multi-ecosystem scanner against the repository
root:

```bash
# Offline structural & hygiene scan (manifests, lockfiles, pinning, dev-in-prod, overlapping libs)
python3 scripts/audit_repo_deps.py --path . [--json]

# Full scan including OSV.dev batch CVE lookup for pinned dependencies
python3 scripts/audit_repo_deps.py --path . --online [--json]
```

The scanner auto-discovers `go.mod`, `package.json`, `requirements*.txt`,
`pyproject.toml`, `Cargo.toml`, and `pom.xml` across the repository (including
monorepo workspaces).

---

## Step 2: Run Ecosystem-Native Deep Checks

Static manifest parsing catches structural issues, but native tooling is
required for **transitive trees**, **reachability**, **unused deps**, and
**SBOM generation**. Run the relevant commands from
[references/ecosystem-audit-commands.md](./references/ecosystem-audit-commands.md):

1. **Vulnerability & Reachability Scan**: `govulncheck`, `npm/pnpm audit`,
   `pip-audit`, `cargo audit`, OWASP Dependency-Check.
2. **Transitive License Scan**: Run the ecosystem license allowlist check from
   `../license-compliance/references/ecosystem-license-tools.md`.
3. **Unused & Duplicate Dependency Detection**: Identify phantom/unused
   dependencies and duplicate major versions in the lockfile.

---

## Step 3: Check All Common Mission-Critical Audit Cases

Verify every category in
[references/common-audit-cases.md](./references/common-audit-cases.md):

1. **Security & Supply Chain** — Direct/transitive CVEs, install-script hooks,
   vendored/forked copies without upstream tracking, insecure `http://` or
   mutable git-branch refs.
2. **Permissive-Only License Compliance** — Any copyleft (`GPL`/`AGPL`/`LGPL`/
   `MPL`), source-available (`BUSL-1.1`/`SSPL-1.0`/`Elastic-2.0`), proprietary,
   or missing license anywhere in the direct or transitive graph.
3. **Lockfile & Pinning Hygiene** — Missing or desynced lockfiles, floating
   ranges (`*`, `latest`, unbounded `>=`), missing cryptographic hashes,
   dev/test packages leaking into production dependencies.
4. **Dependency Bloat & Hygiene** — Unused dependencies, multiple versions of
   the same package, overlapping libraries solving the same problem (e.g.,
   multiple HTTP clients, date libraries, or loggers), excessive transitive
   fan-out.
5. **Lifecycle, Deprecation & Upgrade Debt** — Deprecated/yanked/archived
   packages, N-2+ major-version lag, dependencies pinning EOL runtimes.
6. **SBOM & Reproducibility Readiness** — Ability to generate a clean
   CycloneDX/SPDX SBOM in CI from locked artifacts.

---

## Step 4: Triage Findings (P0–P3)

Classify every finding strictly using
[references/triage-severity-matrix.md](./references/triage-severity-matrix.md):

- **`P0` (Critical — Immediate Blocker)**: Reachable Critical/High CVE,
  forbidden license (`GPL`/`AGPL`/`BUSL`/`SSPL`/proprietary) in production,
  active supply-chain compromise, or `CRITICAL_EOL` library.
- **`P1` (High — Fix This Sprint)**: Deprecated/archived production library,
  missing lockfile in production service, mutable git-branch/unpinned `*`
  dependency, or High CVE in non-critical path.
- **`P2` (Medium — Planned Backlog)**: Unused production dependencies,
  overlapping libraries, duplicate major versions, N-2 major-version lag,
  dev-only packages leaking into prod dependencies, or missing SBOM pipeline.
- **`P3` (Low — Hygiene)**: Minor version drift, stale-but-healthy utility
  packages needing periodic review, optional documentation improvements.

---

## Step 5: Produce the Audit Report & Remediation Backlog

Deliver the findings using
[resources/dependency-audit-report.md](./resources/dependency-audit-report.md)
(and optionally `--json` for CI/ticket automation). See
[examples/sample-repo-audit.md](./examples/sample-repo-audit.md) for a complete
reference output.
