# Mission-Critical Library & Dependency Skills

[![Agent Skills](https://img.shields.io/badge/Agent_Skills-Standard-blue.svg)](https://agentskills.io)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Scripts-Python_3_Stdlib_Only-brightgreen.svg)](https://www.python.org/)
[![Ecosystems](https://img.shields.io/badge/Ecosystems-Go_%7C_JS/TS_%7C_Python_%7C_Rust_%7C_Java-informational.svg)](#supported-ecosystems)

An open-source [Agent Skills](https://agentskills.io) suite that equips AI
coding agents with rigorous, repeatable engineering gates for **choosing new
libraries** and **auditing existing dependencies** in **mission-critical
software**.

> **Zero external dependencies**: All bundled audit scripts use the Python 3
> standard library only and follow progressive disclosure (`SKILL.md` +
> `references/` + `scripts/` + `resources/` + `examples/`).

---

## Why This Skill Suite?

AI agents frequently recommend outdated, bloated, deprecated, or
license-incompatible packages. In mission-critical systems, every dependency is
a long-term operational, security, and legal liability.

This suite enforces:
- **Standard-library-first discipline** (don't add a package when stdlib or < 50 lines of code suffices)
- **Strict Permissive-Only licensing** (`MIT`, `Apache-2.0`, `BSD`, `ISC`, `0BSD`, `Unlicense`, `CC0-1.0`, `Zlib`, `BSL-1.0`) — auto-rejecting `GPL`, `AGPL`, `LGPL`, `MPL`, `BUSL-1.1`, `SSPL-1.0`, `Elastic-2.0`, and proprietary licenses
- **Hard-gate security & supply-chain checks** (OSV.dev CVEs, transitive bloat, bus factor, maintainer reputation, install-script hooks, SBOM readiness)
- **Deprecation, archival & staleness detection** with safe strangler-fig migration playbooks
- **Prioritized P0–P3 remediation reporting** for auditing existing repositories

---

## Skills Included

| Skill | Trigger / Use Case | What It Enforces |
| :--- | :--- | :--- |
| **[`dependency-audit`](./skills/dependency-audit/SKILL.md)** | Auditing an **existing repository's** dependencies (`go.mod`, `package.json`, `requirements*.txt`, `Cargo.toml`, `pom.xml`) | Multi-ecosystem manifest discovery, lockfile & pinning hygiene, dev-in-prod leaks, overlapping/unused deps, OSV.dev batch CVE lookup, P0–P3 risk report (`scripts/audit_repo_deps.py`) |
| **[`library-selection`](./skills/library-selection/SKILL.md)** | Evaluating, comparing, or adopting a **new** third-party library, SDK, or framework | Stdlib-first gate, hard-gate disqualifiers, 0–100 weighted scoring rubric, supply-chain gates, ADR template (`scripts/audit_package.py`) |
| **[`license-compliance`](./skills/license-compliance/SKILL.md)** | Verifying direct or transitive SPDX licenses and dual-license expressions | Strict permissive-only allowlist, compound `AND`/`OR`/`WITH` SPDX parser, transitive license scanner commands (`scripts/check_license.py`) |
| **[`dependency-deprecation-audit`](./skills/dependency-deprecation-audit/SKILL.md)** | Checking deprecation, EOL, archived repos, yanked/retracted versions, or planning a library migration | `CRITICAL_EOL` / `DEPRECATED` / `STALE_REVIEW` / `HEALTHY` classification, strangler-fig migration playbook (`scripts/check_deprecation.py`) |

---

## Supported Ecosystems

- **Go (Golang)** — `go.mod`, `go.sum`, Go proxy, `govulncheck`, `go-licenses`
- **JavaScript / TypeScript** — `package.json`, `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock`, npm registry
- **Python** — `requirements*.txt`, `pyproject.toml`, `uv.lock` / `poetry.lock`, PyPI, `pip-audit`, `deptry`
- **Rust** — `Cargo.toml`, `Cargo.lock`, crates.io, `cargo-deny`, `cargo-audit`
- **Java / JVM** — `pom.xml`, `build.gradle`, Maven Central, OWASP Dependency-Check

---

## Installation

### Via `skills` CLI (Recommended — works with Antigravity, Claude Code, Cursor, Codex, etc.)

```bash
# Install all 4 skills from this repository
npx skills add <owner>/choice-library-skills

# Or install a single skill
npx skills add <owner>/choice-library-skills --skill dependency-audit
npx skills add <owner>/choice-library-skills --skill library-selection
```

### Manual Installation

**Project-local (shared with your team via Git):**

```bash
mkdir -p /path/to/your-project/.agents/skills
cp -r skills/* /path/to/your-project/.agents/skills/
```

**Global (Antigravity / machine-local):**

```bash
mkdir -p ~/.gemini/config/skills
cp -r skills/* ~/.gemini/config/skills/
```

---

## Usage Examples

Once installed, your AI agent automatically activates the relevant skill when
you ask prompts like:

- **Choosing a new library:**
  > *"Evaluate whether we should use `github.com/google/uuid` or `github.com/gofrs/uuid` for our Go payment service."*
- **Auditing an existing repository:**
  > *"Run a full mission-critical dependency audit on this repo and produce a P0–P3 remediation backlog."*
- **Checking license compliance:**
  > *"Verify if `(Apache-2.0 OR GPL-2.0-only)` and all transitive dependencies in this project comply with our permissive-only license policy."*
- **Auditing deprecations & planning migrations:**
  > *"Check if any of our dependencies are deprecated or archived and give me a zero-downtime migration plan."*

---

## Bundled CLI Scripts (Standalone Usage)

Every script is self-contained (Python 3 standard library only) and supports
`--json` output for CI/CD integration.

```bash
# 1. Audit all existing manifests in a repository (add --online for OSV.dev batch CVEs)
python3 skills/dependency-audit/scripts/audit_repo_deps.py --path . [--online] [--json]

# 2. Audit a candidate package before adopting it (registry + GitHub health + OSV.dev CVEs)
python3 skills/library-selection/scripts/audit_package.py --ecosystem go --package github.com/google/uuid [--json]

# 3. Validate an SPDX license expression against the strict permissive-only policy
python3 skills/license-compliance/scripts/check_license.py "(MIT OR Apache-2.0)" [--json]

# 4. Check deprecation flags, GitHub repo archival, and release staleness
python3 skills/dependency-deprecation-audit/scripts/check_deprecation.py --ecosystem npm --package moment [--json]
```

> **Tip:** Set `GITHUB_TOKEN` in your environment to avoid GitHub API rate
> limits when auditing large repositories.

---

## Repository Structure

Follows the [Agent Skills](https://agentskills.io) progressive-disclosure layout:

```text
choice-library-skills/
├── LICENSE
├── README.md
└── skills/
    ├── dependency-audit/
    │   ├── SKILL.md
    │   ├── references/
    │   │   ├── common-audit-cases.md
    │   │   ├── ecosystem-audit-commands.md
    │   │   └── triage-severity-matrix.md
    │   ├── scripts/
    │   │   └── audit_repo_deps.py
    │   ├── resources/
    │   │   └── dependency-audit-report.md
    │   └── examples/
    │       └── sample-repo-audit.md
    ├── library-selection/
    │   ├── SKILL.md
    │   ├── references/
    │   │   ├── scoring-rubric.md
    │   │   ├── supply-chain-security.md
    │   │   └── ecosystems.md
    │   ├── scripts/
    │   │   └── audit_package.py
    │   ├── resources/
    │   │   └── library-evaluation-adr.md
    │   └── examples/
    │       └── sample-evaluation.md
    ├── license-compliance/
    │   ├── SKILL.md
    │   ├── references/
    │   │   ├── spdx-allowlist-denylist.md
    │   │   └── ecosystem-license-tools.md
    │   └── scripts/
    │       └── check_license.py
    └── dependency-deprecation-audit/
        ├── SKILL.md
        ├── references/
        │   ├── deprecation-signals.md
        │   └── migration-playbook.md
        └── scripts/
            └── check_deprecation.py
```

---

## Contributing

Contributions are welcome! To keep this suite reliable for mission-critical
engineering teams:

1. **Follow the Agent Skills standard**: Keep `SKILL.md` concise and place
   detailed rubrics, tables, or ecosystem guides in `references/`.
2. **Zero-dependency scripts**: All helper scripts in `scripts/` must rely
   strictly on the Python 3 standard library.
3. **Test before submitting**: Run `python3 -m py_compile` and verify CLI
   exit codes and `--json` output for any script changes.
4. **Conventional Commits**: Use `feat(...)`, `fix(...)`, `docs(...)`, or
   `chore(...)` in commit messages.

---

## License

Licensed under the [MIT License](./LICENSE).
