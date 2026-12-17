# Changelog

All notable changes to **trusted-deps** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-16

### Added
- **7-Skill Mission-Critical Supply-Chain Suite** following the open Agent Skills standard:
  - `dependency-audit`: Multi-ecosystem repository manifest, lockfile (`package-lock.json`), registry config (`.npmrc`, `pip.conf`, `uv.toml`), and OSV.dev batch CVE auditor (`audit_repo_deps.py`).
  - `library-selection`: Stdlib-first gate, fail-closed hard-gate package auditor (`audit_package.py`), 0–100 weighted rubric, curated 5-ecosystem standards (`category-leaders.md`), and live **Category Peer Benchmark** (`benchmark_peers.py`).
  - `license-compliance`: Strict permissive-only SPDX recursive-descent parser (`check_license.py`) with safe `WITH`-exception allowlist and per-branch alias normalization.
  - `dependency-deprecation-audit`: Registry deprecation, archival, Maven `<relocation>`, Go `retract`/`// Deprecated:`, and `CRITICAL_EOL` checker (`check_deprecation.py`) + strangler-fig migration playbook.
  - `dependency-trust`: Production-grade vs. hobby/weekend project classifier (`check_trust.py`) with bot filtering, `<180d` anti-spoofing cap, weekend-burst detection, and org `SECURITY.md` detection.
  - `ci-supply-chain`: GitHub Actions / GitLab CI / Makefile auditor (`audit_ci_pipelines.py`) enforcing 40-char SHA pinning and blocking `pull_request_target` + checkout and `curl | bash`, plus reusable `trusted-deps-ci-gate.yml` and 7-day `renovate-cooldown.json` templates.
  - `container-supply-chain`: Dockerfile & docker-compose auditor (`audit_containers.py`) enforcing `@sha256:` digest pinning, non-root `USER`, and blocking `:latest`, EOL bases, `ADD http(s)://`, and `privileged: true`.
- **Deterministic Enforcement**:
  - `hooks/pretooluse_dep_guard.py` (auto-detects Google Antigravity and Claude Code `PreToolUse` JSON contracts) + drop-in configs.
  - Zero-dependency `unittest` suite (`tests/test_trusted_deps.py`) and SHA-pinned `.github/workflows/test.yml`.
  - Claude Code native marketplace manifest (`.claude-plugin/marketplace.json`).
