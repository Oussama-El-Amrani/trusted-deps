# Common Mission-Critical Dependency Audit Cases

Use this checklist to ensure no real-world failure mode is missed during an
existing-codebase audit.

## 1. Lockfile & Pinning Hygiene

- **Missing Lockfile**: Production application ships without `go.sum`,
  `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock`, `uv.lock` /
  `poetry.lock` / hashed `requirements.txt`, `Cargo.lock`, or Gradle
  verification metadata.
- **Floating / Unpinned Constraints**: `*`, `latest`, `x`, unbounded `>=`, or
  mutable git references (`git+https://...#main`, branch names instead of
  commit SHAs/tags).
- **Insecure Transport**: `http://` dependency URLs or unverified tarball
  downloads.
- **Dev/Test Leakage into Production**: Testing, linting, mocking, or build
  packages (`pytest`, `jest`, `eslint`, `prettier`, `storybook`, `testify` in
  non-test code, `nodemon`, `black`, `mypy`) placed in production
  `dependencies` instead of `devDependencies` / optional test groups.

## 2. Dependency Bloat & Architectural Hygiene

- **Unused / Phantom Dependencies**: Declared in the manifest but never
  imported anywhere in source code (increases attack surface and build time).
- **Implicit / Undeclared Imports**: Code imports a transitive dependency
  directly without declaring it in the manifest (breaks abruptly on unrelated
  upgrades).
- **Overlapping Libraries (Same Concern)**: Multiple libraries solving the same
  problem in one codebase, e.g.:
  - HTTP clients: `axios` + `got` + `node-fetch` (JS) or `requests` + `httpx`
    + `aiohttp` (Python)
  - Date/time: `moment` + `dayjs` + `luxon` + `date-fns`
  - Logging: `logrus` + `zap` + `zerolog` (Go) or `winston` + `pino` + `bunyan` (JS)
  - Utility belts: `lodash` + `underscore` + `ramda`
- **Duplicate Major Versions**: Multiple copies of the same library resolved in
  the lockfile (e.g., `chalk@4` and `chalk@5`, or `v1` and `v2` of a Go module),
  causing subtle type/singleton bugs and bundle bloat.
- **Transitive Fan-Out Bloat**: A trivial helper library pulling in 30+
  transitive dependencies when stdlib or 20 lines of code would suffice.

## 3. Security & Supply Chain

- **Unpatched Direct & Transitive CVEs**: Known vulnerabilities in OSV/GHSA/NVD.
  Always distinguish *reachable* (P0) vs *unreachable/dev-only* (P1/P2).
- **Suspicious Install Hooks**: npm `preinstall`/`postinstall` scripts or
  Python `setup.py` sdists executing arbitrary code at install time.
- **Unmaintained Vendored / Forked Code**: Local `vendor/` or `replace`
  directives pointing to stale personal forks that miss upstream security
  patches.
- **Missing Provenance / Integrity Checks**: Builds running `npm install`
  instead of `npm ci`, or `pip install` without `--require-hashes` / lockfile.

## 4. License & Legal Compliance (Permissive-Only)

- **Copyleft Contamination**: `GPL`, `AGPL`, `LGPL`, `MPL`, `EPL`, or `CDDL`
  anywhere in direct or transitive production dependencies.
- **Relicensed Upgrades**: A dependency upgraded across a major version that
  switched from `Apache-2.0`/`MIT` to `BUSL-1.1`, `SSPL-1.0`, or `Elastic-2.0`.
- **Missing / Unclear License**: Packages with `UNLICENSED`, `NOASSERTION`, or
  no `LICENSE` file.

## 5. Lifecycle, Deprecation & Upgrade Debt

- **Explicit Deprecation / Archival**: Packages flagged deprecated/yanked or
  whose GitHub repo is archived.
- **Major-Version Lag (N-2+)**: Running two or more major versions behind
  upstream (e.g., v1 when v3 is current), meaning security backports have
  typically ended.
- **EOL Runtime Anchors**: Old dependencies that force the service to stay on
  an EOL runtime (Node < 20, Python < 3.10, Go < 1.22, Java < 17).
- **Silent Abandonment**: > 18 months with no releases/commits and unaddressed
  issue/PR backlog.

## 6. SBOM & Continuous Governance

- **No SBOM Artifact**: CI does not emit a CycloneDX or SPDX SBOM per release.
- **No Automated Update/Advisory Bot**: Missing Renovate, Dependabot, or
  scheduled OSV-Scanner checks in CI.
