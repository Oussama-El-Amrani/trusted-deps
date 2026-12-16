# Ecosystem-Specific Verification Guides

Use these commands and registries to verify package health, transitive bloat,
licenses, and vulnerabilities in each ecosystem.

## Go (Golang)

- **Registry / Docs**: `https://pkg.go.dev/<module>` and `https://proxy.golang.org/<module>/@v/list`
- **Check transitive dependencies**:
  ```bash
  go list -m all
  go mod graph | grep <module>
  ```
- **Check vulnerabilities (call-graph aware)**:
  ```bash
  govulncheck ./...
  ```
- **Check deprecations / retractions**:
  - Look for `// Deprecated:` doc comments on packages/symbols.
  - Inspect `go.mod` upstream for `retract` directives.
- **License scan**: `go-licenses check ./...`

## JavaScript / TypeScript (npm / pnpm / yarn)

- **Registry**: `https://registry.npmjs.org/<package>`
- **Inspect metadata, deprecation, and install scripts**:
  ```bash
  npm view <package> version license deprecated time.modified scripts maintainers
  ```
- **Check transitive footprint**:
  ```bash
  npm ls --all
  ```
- **Check vulnerabilities**:
  ```bash
  npm audit --audit-level=high
  ```
- **Verify provenance**: Look for `"_attestations"` / npm provenance badge
  linked to GitHub Actions / GitLab CI.

## Python (PyPI)

- **Registry**: `https://pypi.org/pypi/<package>/json`
- **Check vulnerabilities**:
  ```bash
  pip-audit
  ```
- **Check transitive dependencies**:
  ```bash
  pipdeptree -p <package>
  ```
- **Check Python version support & yanked releases**:
  - Inspect `requires_python`, `yanked`, `classifiers` (`Development Status :: 7 - Inactive` is an automatic REJECT).
- **Prefer wheels** (`.whl`) and lockfiles with hashes (`uv.lock`, `poetry.lock`, `pip-compile --generate-hashes`).

## Rust (crates.io)

- **Registry**: `https://crates.io/api/v1/crates/<crate>`
- **Check vulnerabilities, licenses, and bans (single tool)**:
  ```bash
  cargo deny check
  cargo audit
  ```
- **Check transitive tree**:
  ```bash
  cargo tree -p <crate>
  ```
- **Check yanked / MSRV**: Verify `yanked: false` and `rust-version` (MSRV)
  compatibility.

## Java / JVM (Maven Central)

- **Registry**: `https://search.maven.org/solrsearch/select?q=g:<group>+AND+a:<artifact>`
- **Check dependency tree**:
  ```bash
  mvn dependency:tree
  # or Gradle:
  ./gradlew dependencies
  ```
- **Check vulnerabilities**:
  ```bash
  mvn org.owasp:dependency-check-maven:check
  ```
- **Verify coordinates & relocation**: Ensure the artifact POM does not contain
  a `<relocation>` block pointing to a newer coordinate, and verify the license
  block in the published `.pom` file.
