# Supply-Chain & Security Gates

Mission-critical software must treat every dependency as untrusted code until
verified. Check every gate below before approval.

## 1. Vulnerability Verification (CVEs & Advisories)

- Query **OSV.dev** (`https://api.osv.dev/v1/query`), GitHub Advisory Database
  (GHSA), and ecosystem-native scanners:
  - **Go**: `govulncheck ./...`
  - **JS/TS**: `npm audit --audit-level=high` / `pnpm audit`
  - **Python**: `pip-audit`
  - **Rust**: `cargo audit`
  - **Java**: OWASP Dependency-Check / `mvn org.owasp:dependency-check-maven:check`
- **Hard Gate**: Any unpatched `CRITICAL` or `HIGH` CVE is an automatic REJECT.
- **Transitive CVEs**: A clean direct dependency with a vulnerable transitive
  dependency still fails this gate unless the vulnerable path is unreachable
  and documented or overridden cleanly.

## 2. Transitive Dependency Bloat

Every transitive dependency multiplies attack surface, license risk, and
upgrade friction.

- **Green**: 0–5 transitive dependencies.
- **Yellow**: 6–25 transitive dependencies (must audit all transitive licenses
  and CVEs).
- **Red**: > 25 transitive dependencies for a utility/leaf library — strong
  signal to pick a leaner alternative or use the standard library.

## 3. Bus Factor & Maintainer Reputation

- **Bus Factor**: Count distinct contributors with meaningful commits in the
  last 12 months. A bus factor of `1` on a complex, security-sensitive package
  (crypto, auth, parsing, networking) is a major operational risk.
- **Maintainer Takeover Check**: Watch for sudden ownership transfers on mature
  packages, new maintainers pushing opaque minified code, or newly added
  install hooks.
- **Governance**: Prefer packages under neutral foundations (CNCF, Apache,
  Linux Foundation, Rust/Go/Python core ecosystems) or established engineering
  organizations with formal security response teams.

## 4. Typosquatting & Package Integrity

- Verify the exact package name spelling against official documentation and the
  upstream repository's `README.md`.
- Confirm the registry package links back to the genuine source repository (and
  vice versa).
- Inspect install-time hooks:
  - **npm**: Reject packages with suspicious `preinstall` / `postinstall`
    scripts that download binaries or run shell scripts.
  - **PyPI**: Prefer pure-Python wheels (`.whl`) over arbitrary `setup.py`
    source distributions (`sdist`) when possible.

## 5. SBOM & Pinning Requirements

Once approved, every dependency in mission-critical software MUST be:

1. **Pinned with cryptographic integrity** (`go.sum`, `package-lock.json` /
   `pnpm-lock.yaml`, `uv.lock` / `requirements.txt --require-hashes`,
   `Cargo.lock`, Gradle verification metadata).
2. **Tracked in an SBOM** (CycloneDX or SPDX format) generated in CI (e.g., via
   `syft`, `cyclonedx-gomod`, `cdxgen`, `cargo-cyclonedx`).
3. **Continuously monitored** via automated dependency & advisory scanning
   (Dependabot, Renovate, OSV-Scanner).
