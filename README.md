# trusted-deps

> **Safe, mission-critical library selection & dependency auditing for AI coding agents.**

[![CI](https://github.com/Oussama-El-Amrani/trusted-deps/actions/workflows/test.yml/badge.svg)](https://github.com/Oussama-El-Amrani/trusted-deps/actions/workflows/test.yml)
[![Agent Skills](https://img.shields.io/badge/Agent_Skills-Standard-blue.svg)](https://agentskills.io)
[![Compatible Agents](https://img.shields.io/badge/Agents-Claude_Code_%7C_Antigravity_%7C_Cursor_%7C_Codex_%7C_Copilot-purple.svg)](#installation)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Scripts-Python_3_Stdlib_Only-brightgreen.svg)](https://www.python.org/)
[![Ecosystems](https://img.shields.io/badge/Ecosystems-Go_%7C_JS/TS_%7C_Python_%7C_Rust_%7C_Java-informational.svg)](#supported-ecosystems)

```bash
# Quick Install (works with Claude Code, Antigravity, Cursor, Codex, Windsurf)
npx skills add Oussama-El-Amrani/trusted-deps
```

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
- **Automatic Category Peer Benchmarking** comparing current/candidate packages against the top 3–5 proven industry standards so agents never settle for hobby or niche libraries
- **Prioritized P0–P3 remediation reporting** for auditing existing repositories

---

## See It In Action

```text
# 1. PreToolUse Hook blocks unsafe / unsound / legacy installs BEFORE execution
$ echo '{"tool_name":"Bash","tool_input":{"command":"cargo add serde_yml"}}' | python3 hooks/pretooluse_dep_guard.py
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
  "permissionDecisionReason": "trusted-deps: Blocked banned/legacy package 'serde_yml' (deprecated & unsound GHSA-hhw4-xg65-fp2x — use yaml_serde or yaml-rust2)."}}

# 2. Strict Permissive-Only SPDX Gate catches sneaky commercial clauses
$ python3 skills/license-compliance/scripts/check_license.py "Apache-2.0 WITH Commons-Clause"
Expression : Apache-2.0 WITH Commons-Clause
Verdict    : REJECTED
  [REJECT] Apache-2.0 WITH Commons-Clause (exception 'Commons-Clause' is not in the safe-exception allowlist)

# 3. Category Peer Benchmark catches hobby/legacy choices & recommends the industry standard
$ python3 skills/library-selection/scripts/benchmark_peers.py --ecosystem npm --current moment --peers date-fns,luxon --category "Date/Time"
Verdict      : HOBBY_OR_NICHE_CHOICE
Top Standard : date-fns (+52 pts, tier=PRODUCTION_GRADE, 0 CVEs, permissive license)
```

---

## Skills Included

| Skill | Trigger / Use Case | What It Enforces |
| :--- | :--- | :--- |
| **[`dependency-audit`](./skills/dependency-audit/SKILL.md)** | Auditing an **existing repository's** dependencies (`go.mod`, `package.json`, `requirements*.txt`, `Cargo.toml`, `pom.xml`) | Multi-ecosystem manifest discovery, lockfile & pinning hygiene, dev-in-prod leaks, overlapping/unused deps, OSV.dev batch CVE lookup, P0–P3 risk report (`scripts/audit_repo_deps.py`) |
| **[`library-selection`](./skills/library-selection/SKILL.md)** | Evaluating, comparing, or adopting a **new** third-party library, SDK, or framework | Stdlib-first gate, hard-gate disqualifiers, 0–100 weighted scoring rubric, Category Peer Benchmark (`scripts/benchmark_peers.py` + `references/category-leaders.md`), ADR template (`scripts/audit_package.py`) |
| **[`license-compliance`](./skills/license-compliance/SKILL.md)** | Verifying direct or transitive SPDX licenses and dual-license expressions | Strict permissive-only allowlist, compound `AND`/`OR`/`WITH` SPDX parser, transitive license scanner commands (`scripts/check_license.py`) |
| **[`dependency-deprecation-audit`](./skills/dependency-deprecation-audit/SKILL.md)** | Checking deprecation, EOL, archived repos, yanked/retracted versions, or planning a library migration | `CRITICAL_EOL` / `DEPRECATED` / `STALE_REVIEW` / `HEALTHY` classification, strangler-fig migration playbook (`scripts/check_deprecation.py`) |
| **[`dependency-trust`](./skills/dependency-trust/SKILL.md)** | Evaluating whether a library is **production-maintained** vs a **hobby/weekend project** or single-author abandonware | Bus factor & contributor concentration, org vs personal repo, SemVer & release cadence, CI & `SECURITY.md`, hobby red flags (`scripts/check_trust.py`) |
| **[`ci-supply-chain`](./skills/ci-supply-chain/SKILL.md)** | Authoring or auditing **CI/CD pipelines** (`.github/workflows`, `.gitlab-ci.yml`, `Makefile`, Renovate/Dependabot) | Full 40-char SHA action pinning, blocks `pull_request_target` + checkout, `curl \| bash`, `write-all` permissions, 7-day release cooldown template (`scripts/audit_ci_pipelines.py`) |
| **[`container-supply-chain`](./skills/container-supply-chain/SKILL.md)** | Authoring or auditing **Dockerfiles, Containerfiles, and docker-compose** specs | Immutable `@sha256:` digest pinning, blocks `:latest`, EOL OS/runtime tags, `ADD http(s)://`, `curl \| bash`, `privileged: true`, and root containers (`scripts/audit_containers.py`) |

---

## Supported Ecosystems

- **Go (Golang)** — `go.mod`, `go.sum`, Go proxy, `govulncheck`, `go-licenses`
- **JavaScript / TypeScript** — `package.json`, `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock`, npm registry
- **Python** — `requirements*.txt`, `pyproject.toml`, `uv.lock` / `poetry.lock`, PyPI, `pip-audit`, `deptry`
- **Rust** — `Cargo.toml`, `Cargo.lock`, crates.io, `cargo-deny`, `cargo-audit`
- **Java / JVM** — `pom.xml`, `build.gradle`, Maven Central, OWASP Dependency-Check

---

## Installation

`trusted-deps` follows the open [Agent Skills](https://agentskills.io) standard and
works out of the box with **Claude Code**, **Google Antigravity**, **Cursor**,
**OpenAI Codex CLI**, **GitHub Copilot**, **Windsurf**, and any other
Agent Skills-compatible coding assistant.

### Option 1: Universal Installer (`npx skills` — Recommended)

Automatically detects and installs into Claude Code, Antigravity, Cursor,
Codex, Windsurf, and more:

```bash
# Install all 7 skills
npx skills add Oussama-El-Amrani/trusted-deps

# Or install a single skill
npx skills add Oussama-El-Amrani/trusted-deps --skill dependency-audit
npx skills add Oussama-El-Amrani/trusted-deps --skill library-selection
```

### Option 2: Agent-Specific Installation

First, clone this repository (or download a release):

```bash
git clone https://github.com/Oussama-El-Amrani/trusted-deps.git
cd trusted-deps
```

Then copy `skills/*` to your agent's project-local or global skills directory:

| AI Agent | Project-Local Path (Shared via Git) | Global Path (Machine-Local) |
| :--- | :--- | :--- |
| **Claude Code** | `.claude/skills/` | `~/.claude/skills/` |
| **Google Antigravity** | `.agents/skills/` | `~/.gemini/config/skills/` |
| **Cursor** | `.cursor/skills/` (or `.agents/skills/`) | `~/.cursor/skills/` |
| **OpenAI Codex CLI** | `.agents/skills/` | `~/.codex/skills/` |
| **GitHub Copilot** | `.github/skills/` (or `.agents/skills/`) | `~/.copilot/skills/` |
| **Windsurf** | `.windsurf/skills/` | `~/.codeium/windsurf/skills/` |

#### Claude Code

```bash
# Via Claude Code native plugin marketplace
/plugin marketplace add Oussama-El-Amrani/trusted-deps

# Or manual project-local install
mkdir -p /path/to/your-project/.claude/skills
cp -r skills/* /path/to/your-project/.claude/skills/

# Global (all projects)
mkdir -p ~/.claude/skills
cp -r skills/* ~/.claude/skills/
```

#### Google Antigravity

```bash
# Project-local
mkdir -p /path/to/your-project/.agents/skills
cp -r skills/* /path/to/your-project/.agents/skills/

# Global (all projects)
mkdir -p ~/.gemini/config/skills
cp -r skills/* ~/.gemini/config/skills/
```

#### Cursor

```bash
# Project-local
mkdir -p /path/to/your-project/.cursor/skills
cp -r skills/* /path/to/your-project/.cursor/skills/

# Global (all projects)
mkdir -p ~/.cursor/skills
cp -r skills/* ~/.cursor/skills/
```

#### OpenAI Codex CLI

```bash
# Project-local
mkdir -p /path/to/your-project/.agents/skills
cp -r skills/* /path/to/your-project/.agents/skills/

# Global (all projects)
mkdir -p ~/.codex/skills
cp -r skills/* ~/.codex/skills/
```

#### GitHub Copilot & Windsurf

```bash
# GitHub Copilot (project-local)
mkdir -p /path/to/your-project/.github/skills
cp -r skills/* /path/to/your-project/.github/skills/

# Windsurf (project-local / global)
mkdir -p /path/to/your-project/.windsurf/skills
cp -r skills/* /path/to/your-project/.windsurf/skills/
# Global: cp -r skills/* ~/.codeium/windsurf/skills/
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
- **Evaluating maintainer trust (production vs hobby project):**
  > *"Is this GitHub library a trusted, actively maintained production project or a hobby/weekend project?"*
- **Hardening CI/CD pipelines & Dockerfiles:**
  > *"Audit our GitHub Actions workflows and Dockerfiles for unpinned actions, mutable base images, and supply-chain risks."*

---

## Bundled CLI Scripts (Standalone Usage)

Every script is self-contained (Python 3 standard library only) and supports
`--json` output for CI/CD integration.

```bash
# 1. Audit all existing manifests in a repository (add --online for OSV.dev batch CVEs)
python3 skills/dependency-audit/scripts/audit_repo_deps.py --path . [--online] [--json]

# 2. Audit a candidate package before adopting it (registry + GitHub health + OSV.dev CVEs)
python3 skills/library-selection/scripts/audit_package.py --ecosystem go --package github.com/google/uuid [--json]

# 2b. Benchmark a package against top competing category leaders (Adoption + Maintenance + Trust + Security)
python3 skills/library-selection/scripts/benchmark_peers.py --ecosystem npm --current moment --peers date-fns,luxon,dayjs --category "Date/Time" [--json]

# 3. Validate an SPDX license expression against the strict permissive-only policy
python3 skills/license-compliance/scripts/check_license.py "(MIT OR Apache-2.0)" [--json]

# 4. Check deprecation flags, GitHub repo archival, and release staleness
python3 skills/dependency-deprecation-audit/scripts/check_deprecation.py --ecosystem npm --package moment [--json]

# 5. Evaluate maintainer trust & maturity (production-grade vs hobby project)
python3 skills/dependency-trust/scripts/check_trust.py --repo google/uuid [--json]

# 6. Audit CI/CD workflows & Makefiles for unpinned actions, pwn-requests, and curl|bash
python3 skills/ci-supply-chain/scripts/audit_ci_pipelines.py --path . [--json]

# 7. Audit Dockerfiles & docker-compose files for unpinned images, EOL bases, and root containers
python3 skills/container-supply-chain/scripts/audit_containers.py --path . [--json]
```

> **Tip:** Set `GITHUB_TOKEN` in your environment to avoid GitHub API rate
> limits when auditing large repositories.

---

## Deterministic Enforcement: PreToolUse Hooks & CI Status Checks

Agent Skills guide the model at the instruction layer; in a mission-critical
software factory, pair them with **deterministic PreToolUse hooks** and
**required CI status checks** bundled in this repository:

### 1. PreToolUse Agent Hook (`hooks/pretooluse_dep_guard.py`)

Intercepts shell commands before execution (auto-detecting both **Google
Antigravity** and **Claude Code** JSON payloads) to:
- **Hard-DENY** `curl | bash`, `--trusted-host`, `--extra-index-url`,
  `http://` installs, floating `@latest`/`@*` installs, and known
  banned/archived/copyleft packages (`moment`, `pycrypto`, `psycopg`,
  `serde_yml`, `gopkg.in/yaml.v3`, `logback-classic`, etc.).
- **Gate** any new package install (`npm/pnpm/yarn/bun add|install`,
  `pip/uv/poetry install|add`, `go get`, `cargo add`) via `TRUSTED_DEPS_HOOK_MODE`:
  - `ask` *(default)*: forces explicit human confirmation before installing.
  - `live`: executes `audit_package.py --json` live and fails closed on
    `REJECT` (exit `1`) or `ERROR` (exit `3`).
  - `strict`: blocks all direct installs until audited.

```bash
# Google Antigravity (project-local)
mkdir -p /path/to/your-project/.agents/hooks
cp hooks/pretooluse_dep_guard.py /path/to/your-project/.agents/hooks/
cp hooks/antigravity-hooks.json /path/to/your-project/.agents/hooks.json

# Claude Code (project-local)
mkdir -p /path/to/your-project/.claude/hooks
cp hooks/pretooluse_dep_guard.py /path/to/your-project/.claude/hooks/
# Merge hooks/claude-code-settings.json into .claude/settings.json
```

### 2. Required GitHub Actions CI Status Check Template (`skills/ci-supply-chain/resources/trusted-deps-ci-gate.yml`)

Copy [`skills/ci-supply-chain/resources/trusted-deps-ci-gate.yml`](./skills/ci-supply-chain/resources/trusted-deps-ci-gate.yml)
into your target application repository's `.github/workflows/` directory and
mark both jobs as **Required Status Checks** in branch protection:
- **`trusted-deps-json-gates`**: Runs `audit_repo_deps.py --online --json`,
  `audit_ci_pipelines.py --json`, and `audit_containers.py --json`, uploading
  JSON reports as artifacts.
- **`native-ecosystem-scanners`**: Auto-detects project manifests/Dockerfiles
  and runs `govulncheck` (Go), `cargo-deny` (Rust), `pip-audit` (Python),
  `trivy` (filesystem/IaC), and `cosign` (Sigstore image attestation).
- All GitHub Actions are pinned to 40-char commit SHAs with
  `permissions: contents: read`.

---

## Repository Structure

Follows the [Agent Skills](https://agentskills.io) progressive-disclosure layout:

```text
trusted-deps/
├── .github/
│   └── workflows/
│       └── test.yml                  # CI testing trusted-deps's own scripts & hooks
├── hooks/
│   ├── antigravity-hooks.json
│   ├── claude-code-settings.json
│   └── pretooluse_dep_guard.py
├── tests/
│   └── test_trusted_deps.py               # Zero-dependency unittest suite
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
    │   │   ├── category-leaders.md
    │   │   ├── scoring-rubric.md
    │   │   ├── supply-chain-security.md
    │   │   └── ecosystems.md
    │   ├── scripts/
    │   │   ├── audit_package.py
    │   │   └── benchmark_peers.py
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
    ├── dependency-deprecation-audit/
    │   ├── SKILL.md
    │   ├── references/
    │   │   ├── deprecation-signals.md
    │   │   └── migration-playbook.md
    │   └── scripts/
    │       └── check_deprecation.py
    ├── dependency-trust/
    │   ├── SKILL.md
    │   ├── references/
    │   │   ├── trust-vs-hobby-signals.md
    │   │   └── maintainer-due-diligence.md
    │   ├── examples/
    │   │   └── sample-trust-verdicts.md
    │   └── scripts/
    │       └── check_trust.py
    ├── ci-supply-chain/
    │   ├── SKILL.md
    │   ├── references/
    │   │   └── ci-threats-and-controls.md
    │   ├── resources/
    │   │   ├── renovate-cooldown.json
    │   │   └── trusted-deps-ci-gate.yml
    │   └── scripts/
    │       └── audit_ci_pipelines.py
    └── container-supply-chain/
        ├── SKILL.md
        ├── references/
        │   └── dockerfile-hardening.md
        └── scripts/
            └── audit_containers.py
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
