---
name: license-compliance
description: >-
  Strict permissive-only license compliance skill for mission-critical software.
  Use whenever evaluating a candidate package's license, auditing transitive
  dependencies, checking SPDX expressions (AND/OR/WITH), verifying dual-license
  terms, or generating license compliance reports. Allows only permissive OSI
  licenses (MIT, Apache-2.0, BSD, ISC, 0BSD, Unlicense) and auto-rejects
  copyleft (GPL/AGPL/LGPL/MPL), source-available (SSPL/BUSL/Elastic-2.0), and
  paid/proprietary licenses.
---

# Mission-Critical License Compliance (Permissive Only)

This policy enforces **strict permissive-only, free-to-use licensing** across
both direct and transitive dependencies. Never guess a package's license from
its README badge alone—verify the actual `LICENSE` file and registry metadata.

## Policy Summary

- **ALLOWED (Permissive Only)**: `MIT`, `MIT-0`, `Apache-2.0`, `BSD-2-Clause`,
  `BSD-3-Clause`, `BSD-3-Clause-Clear`, `ISC`, `0BSD`, `Unlicense`, `CC0-1.0`,
  `Zlib`, `BSL-1.0` (Boost Software License 1.0).
- **AUTO-REJECT**:
  - **Strong & Weak Copyleft**: `GPL-*`, `AGPL-*`, `LGPL-*`, `MPL-*`, `EPL-*`,
    `CDDL-*`, `EUPL-*`, `CPAL-*`.
  - **Source-Available / Commercial-Gated**: `BUSL-1.1` (Business Source
    License), `SSPL-1.0`, `Elastic-2.0`, `FSL-*`, `Commons-Clause`,
    non-commercial (`CC-BY-NC-*`), or any paid/proprietary license.
  - **Unlicensed / Ambiguous**: Missing `LICENSE` file, `NOASSERTION`,
    `SEE LICENSE IN ...` without verification, or custom bespoke licenses.

See [references/spdx-allowlist-denylist.md](./references/spdx-allowlist-denylist.md)
for the complete decision table and edge-case rules.

---

## Step 1: Validate the License Expression

Run the bundled zero-dependency SPDX expression checker against the package's
SPDX identifier or compound expression:

```bash
python3 scripts/check_license.py "<SPDX_EXPRESSION>" [--json]
```

### Compound Expression Rules

- **`A OR B` (Dual-Licensed)**: **PASS** if at least one branch is in the
  permissive allowlist (e.g., `MIT OR Apache-2.0` or `Apache-2.0 OR GPL-2.0`).
  Document explicitly which permissive branch the project elects.
- **`A AND B` (Conjunctive)**: **PASS** only if **every** license in the
  conjunction is in the permissive allowlist. If any component is non-permissive,
  **REJECT**.
- **Custom / `WITH` Exceptions**: Strip/inspect exceptions carefully; only
  approved permissive base licenses with non-restrictive exceptions pass.

---

## Step 2: Audit Transitive Dependencies

A permissive direct dependency can still pull in a `GPL` or `BUSL-1.1`
transitive dependency. Always scan the full dependency tree using the
ecosystem-native license scanner in
[references/ecosystem-license-tools.md](./references/ecosystem-license-tools.md).

---

## Step 3: Verify License Hygiene & Obligations

Even permissive licenses carry lightweight legal obligations for production
software:

1. **Preserve Copyright & Notice Files**: Bundle `LICENSE` and `NOTICE` (for
   `Apache-2.0`) artifacts in release distributions or SBOM outputs.
2. **Watch for License Changes Across Versions**: Some popular open-source
   projects switched from `Apache-2.0`/`MIT` to `BUSL-1.1` or `SSPL-1.0` in
   newer major versions. Verify the license of the **exact pinned version**,
   not just the repository's historical reputation.
3. **Fail CI on Violations**: Recommend adding automated license allowlist
   enforcement in CI so non-permissive packages cannot sneak in during future
   upgrades.
