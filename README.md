# Mission-Critical Library Selection Skills

A standard-compliant [Agent Skills](https://agentskills.io) suite that teaches
AI coding agents how to rigorously evaluate, audit, and select third-party
libraries and packages for **mission-critical software**.

## Skills Included

| Skill | Purpose | Key Gates & Tools |
| :--- | :--- | :--- |
| **[`dependency-audit`](./skills/dependency-audit/SKILL.md)** | **Existing-codebase audit orchestrator** across Go, JS/TS, Python, Rust, and Java | Auto-discovers manifests, lockfile/pinning hygiene, dev-in-prod leaks, overlapping/unused deps, OSV batch CVEs, P0–P3 triage report, `scripts/audit_repo_deps.py` |
| **[`library-selection`](./skills/library-selection/SKILL.md)** | End-to-end decision workflow for adopting any **new** third-party package | Stdlib-first check, hard-gate disqualifiers, 0–100 weighted rubric, supply-chain & SBOM checks, ADR template, `scripts/audit_package.py` |
| **[`license-compliance`](./skills/license-compliance/SKILL.md)** | Strict **Permissive-Only** license enforcement across direct & transitive dependencies | Allows only `MIT`, `Apache-2.0`, `BSD`, `ISC`, `0BSD`, `Unlicense`, `CC0-1.0`, `Zlib`, `BSL-1.0`; auto-rejects `GPL`/`AGPL`/`LGPL`/`MPL`/`BUSL`/`SSPL`/proprietary; `scripts/check_license.py` |
| **[`dependency-deprecation-audit`](./skills/dependency-deprecation-audit/SKILL.md)** | Detects explicit deprecation, repository archival, yanked/retracted releases, and silent abandonment | `CRITICAL_EOL` / `DEPRECATED` / `STALE_REVIEW` / `HEALTHY` classification, strangler-fig migration playbook, `scripts/check_deprecation.py` |

## Standard Folder Structure

```text
choice-library-skills/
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

## Quick Start & Installation

### Option 1: Project-Local (Workspace Discovery)
Copy the `skills/` folders into your repository's `.agents/skills/` directory:

```bash
mkdir -p /path/to/your-project/.agents/skills
cp -r skills/* /path/to/your-project/.agents/skills/
```

### Option 2: Global Installation (Antigravity / Compatible Agents)
Copy or symlink into your global skills directory:

```bash
mkdir -p ~/.gemini/config/skills
cp -r skills/* ~/.gemini/config/skills/
```

## Running the Bundled Audit Scripts Directly

All scripts use **Python 3 standard library only** (zero external dependencies).

```bash
# 1. Audit all existing dependencies in a repository (add --online for OSV.dev batch CVEs)
python3 skills/dependency-audit/scripts/audit_repo_deps.py --path /path/to/repo

# 2. Audit a candidate package before adopting it (registry + GitHub health + OSV.dev CVEs)
python3 skills/library-selection/scripts/audit_package.py --ecosystem go --package github.com/google/uuid

# 3. Validate an SPDX license expression (Permissive-Only gate)
python3 skills/license-compliance/scripts/check_license.py "(MIT OR Apache-2.0)"

# 4. Check deprecation, repo archival, and release staleness
python3 skills/dependency-deprecation-audit/scripts/check_deprecation.py --ecosystem npm --package moment
```
