---
name: ci-supply-chain
description: >-
  CI/CD pipeline and build-dependency supply-chain security skill for
  mission-critical software. Use BEFORE creating, editing, or auditing GitHub
  Actions (.github/workflows/*.yml), GitLab CI (.gitlab-ci.yml), Makefiles, or
  Renovate/Dependabot configs. Blocks mutable action tags (@v4/@main, preventing
  tj-actions-style compromises), pull_request_target code execution, curl|bash
  scripts, overly broad GITHUB_TOKEN permissions, and enforces release cooldowns.
---

# CI/CD Supply-Chain Security

A compromised CI/CD pipeline has access to production secrets, signing keys,
and release artifacts—bypassing every application-level dependency gate. Apply
these controls whenever authoring or auditing CI workflows.

## Step 1: Run the Automated CI Pipeline Auditor

Run the bundled zero-dependency scanner against the repository:

```bash
python3 <ci-supply-chain-dir>/scripts/audit_ci_pipelines.py --path . [--json]
```

Exit codes follow the unified fail-closed contract:
- `0` = No `P0`/`P1` findings
- `1` = `P0` or `P1` CI supply-chain findings detected
- `3` = Invalid path / scan error

---

## Step 2: Enforce Non-Negotiable CI Hard Gates

| Gate | Requirement | Severity if Violated |
| :--- | :--- | :---: |
| **Full-SHA Action Pinning** | Every third-party `uses:` MUST be pinned to a full 40-char commit SHA with a version comment (e.g., `actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`). Never pin to mutable tags (`@v4`) or branches (`@main`). | `P1` |
| **No `pull_request_target` + Untrusted Checkout** | Never combine `on: pull_request_target` with checking out `github.event.pull_request.head.sha` or `head.ref`. | `P0` |
| **No `curl \| bash` / Remote Script Execution** | Never pipe remote URLs into `sh`/`bash`/`python`. Download pinned versioned binaries with SHA-256 checksum verification. | `P0` |
| **Least-Privilege `permissions`** | Always declare top-level `permissions: contents: read` (never `write-all`) and grant elevated scopes only on the specific job that needs them. | `P0` (`write-all`) / `P1` (missing) |
| **Pinned Docker Actions & CI Tools** | Pin `uses: docker://...@sha256:...` and exact versions for any CLI tool installed in CI steps. | `P1` / `P2` |

See [references/ci-threats-and-controls.md](./references/ci-threats-and-controls.md)
for detailed attack scenarios and hardened workflow patterns.

---

## Step 3: Configure Release Cooldowns & Required CI Gate Template

To defend against freshly published supply-chain malware (which is typically
detected and pulled within 24–72 hours), configure a **7-day minimum release
age cooldown** for automated dependency updates (except urgent security
patches) and enforce required CI supply-chain status checks:

- **Renovate cooldown template**: [resources/renovate-cooldown.json](./resources/renovate-cooldown.json)
- **GitHub Actions CI gate template** (runs `trusted-deps` `--json` CLIs + `govulncheck`, `cargo-deny`, `pip-audit`, `trivy`, `cosign`): [resources/trusted-deps-ci-gate.yml](./resources/trusted-deps-ci-gate.yml)
