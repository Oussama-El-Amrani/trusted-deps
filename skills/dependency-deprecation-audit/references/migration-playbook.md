# Safe Migration Playbook for Mission-Critical Systems

Never perform a "big-bang" library swap in a mission-critical codebase without
an isolation seam and rollback path.

## Phase 1: Freeze & Contain

1. **Block New Imports**: Add a linter rule (e.g., `depguard` in Go,
   `no-restricted-imports` in ESLint, `cargo-deny` bans in Rust) preventing any
   new code from importing the deprecated package.
2. **Inventory Call Sites**: Locate every file and symbol referencing the
   deprecated dependency.

## Phase 2: Introduce an Internal Adapter (Strangler Fig)

1. Define a narrow, domain-specific internal interface wrapping the capability
   the deprecated library provides.
2. Route existing call sites through the adapter while keeping the old library
   as the backing implementation.
3. Add characterization / contract tests covering edge cases, error semantics,
   and performance budgets.

## Phase 3: Implement & Verify the Replacement

1. Vet the replacement library using `library-selection` + `license-compliance`.
2. Implement the same internal adapter using the new library (or standard
   library).
3. Run the identical contract test suite against both implementations.
4. For high-risk paths (auth, crypto, serialization, payments), run shadow
   comparison or canary rollout behind a feature flag.

## Phase 4: Cutover & Cleanup

1. Switch production traffic to the new implementation and monitor error rates,
   latency, and memory metrics.
2. Remove the deprecated package from the manifest and lockfile (`go mod tidy`,
   `npm uninstall`, `cargo update`, etc.).
3. Regenerate the SBOM and close the deprecation tracking ticket.
