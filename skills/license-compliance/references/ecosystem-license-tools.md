# Ecosystem Transitive License Audit Tools

Run these commands to inspect **all** direct and transitive dependency licenses
and enforce the permissive-only allowlist in CI.

## Go (Golang)

```bash
# Report all module licenses in CSV format
go-licenses report ./...

# Fail if any forbidden license is present
go-licenses check ./... --allowed_licenses=MIT,MIT-0,Apache-2.0,BSD-2-Clause,BSD-3-Clause,BSD-3-Clause-Clear,ISC,0BSD,Unlicense,CC0-1.0,Zlib,BSL-1.0
```

## JavaScript / TypeScript (npm / pnpm)

```bash
# List all production dependency licenses
npx license-checker-rseidelsohn --production --summary

# Fail on any license outside the permissive allowlist
npx license-checker-rseidelsohn --production \
  --onlyAllow "MIT;MIT-0;Apache-2.0;BSD-2-Clause;BSD-3-Clause;BSD-3-Clause-Clear;ISC;0BSD;Unlicense;CC0-1.0;Zlib;BSL-1.0"
```

## Python (PyPI)

```bash
# Export license table for installed environment
pip-licenses --format=markdown --with-urls

# Fail on unauthorized licenses
pip-licenses --allow-only="MIT License;Apache Software License;BSD License;ISC License (ISCL);The Unlicense (Unlicense)"
```

## Rust (crates.io)

Configure `deny.toml` with `cargo-deny`:

```toml
[licenses]
allow = [
  "MIT",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "BSD-3-Clause-Clear",
  "ISC",
  "0BSD",
  "Unlicense",
  "CC0-1.0",
  "Zlib",
  "BSL-1.0",
  "MIT-0",
]
```

```bash
cargo deny check licenses
```

## Java / JVM (Maven / Gradle)

```bash
# Maven
mvn license:aggregate-add-third-party

# Gradle (using com.github.jk1.dependency-license-report)
./gradlew generateLicenseReport
```

## Cross-Ecosystem SBOM License Extraction

```bash
# Generate CycloneDX SBOM including detected licenses
syft dir:. -o cyclonedx-json=sbom.cdx.json
```
