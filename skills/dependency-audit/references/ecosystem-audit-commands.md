# Ecosystem-Native Deep Audit Commands

Run these commands alongside `scripts/audit_repo_deps.py` to inspect transitive
graphs, unused dependencies, reachability, and SBOM generation.

## Go (Golang)

```bash
# Call-graph reachable vulnerability audit
govulncheck ./...

# Detect unused/missing deps and tidy go.mod + go.sum
go mod tidy -diff

# List outdated direct dependencies
go list -u -m -f '{{if not .Indirect}}{{.}}{{end}}' all

# Verify checksums against go.sum
go mod verify

# Strict permissive-only license audit
go-licenses check ./... --allowed_licenses=MIT,MIT-0,Apache-2.0,BSD-2-Clause,BSD-3-Clause,BSD-3-Clause-Clear,ISC,0BSD,Unlicense,CC0-1.0,Zlib,BSL-1.0
```

## JavaScript / TypeScript (npm / pnpm / yarn)

```bash
# Reproducible install check (fails if lockfile is out of sync)
npm ci --dry-run

# Production vulnerability audit
npm audit --omit=dev --audit-level=high

# Outdated packages
npm outdated

# Detect unused & missing dependencies
npx knip   # or: npx depcheck

# Detect duplicate versions in dependency tree
npm ls --all

# Strict permissive-only license audit
npx license-checker-rseidelsohn --production \
  --onlyAllow "MIT;MIT-0;Apache-2.0;BSD-2-Clause;BSD-3-Clause;BSD-3-Clause-Clear;ISC;0BSD;Unlicense;CC0-1.0;Zlib;BSL-1.0"
```

## Python (PyPI / uv / Poetry / pip)

```bash
# Vulnerability audit
pip-audit

# Inspect full dependency tree & conflicts
pip check
pipdeptree

# Detect unused / undeclared dependencies
deptry .

# Outdated packages
pip list --outdated

# License inventory
pip-licenses --format=markdown --with-urls
```

## Rust (crates.io)

```bash
# Unified advisories, licenses, bans, duplicate crates, and sources check
cargo deny check

# Detailed CVE audit
cargo audit

# Detect duplicate crate versions
cargo tree --duplicates

# Detect unused dependencies (nightly or cargo-machete)
cargo machete
```

## Java / JVM (Maven / Gradle)

```bash
# Maven: unused/undeclared deps, dependency tree, and CVEs
mvn dependency:analyze
mvn dependency:tree
mvn org.owasp:dependency-check-maven:check
mvn versions:display-dependency-updates

# Gradle: dependency tree & updates
./gradlew dependencies
./gradlew dependencyCheckAnalyze
```

## Cross-Ecosystem SBOM & OSV Scanning

```bash
# Scan all lockfiles in repo with Google OSV-Scanner
osv-scanner scan -r .

# Generate CycloneDX SBOM
syft dir:. -o cyclonedx-json=sbom.cdx.json
```
