# SPDX Allowlist & Denylist Reference

This matrix defines the strict **Permissive-Only** policy for mission-critical
software.

## 1. Allowed Licenses (Permissive OSI / Public Domain)

| SPDX ID | Name | Key Obligations |
| :--- | :--- | :--- |
| `MIT` / `MIT-0` | MIT License / MIT No Attribution | Retain copyright & license notice (`MIT-0` requires none) |
| `Apache-2.0` | Apache License 2.0 | Retain `LICENSE` & `NOTICE`; includes explicit patent grant |
| `BSD-2-Clause` | BSD 2-Clause "Simplified" | Retain copyright & license notice |
| `BSD-3-Clause` | BSD 3-Clause "New" / "Revised" | Retain notice; no endorsement using author's name |
| `BSD-3-Clause-Clear` | BSD 3-Clause Clear | Same as BSD-3-Clause, no patent grant |
| `ISC` | ISC License | Retain copyright & license notice |
| `0BSD` | BSD Zero Clause | No attribution required |
| `Unlicense` | The Unlicense | Public domain dedication |
| `CC0-1.0` | Creative Commons Zero v1.0 | Public domain dedication (note: no patent grant) |
| `Zlib` | zlib License | Retain notice; mark modified source versions |
| `BSL-1.0` | Boost Software License 1.0 | Permissive OSI license (**distinct from Business Source License `BUSL-1.1`**) |

## 2. Auto-Reject Licenses

| Category | Examples (SPDX IDs) | Reason for Rejection |
| :--- | :--- | :--- |
| **Strong Copyleft** | `GPL-2.0-only`, `GPL-2.0-or-later`, `GPL-3.0-only`, `GPL-3.0-or-later`, `AGPL-3.0-only`, `AGPL-3.0-or-later` | Reciprocal source-disclosure obligations (including network use for AGPL) |
| **Weak Copyleft** | `LGPL-2.1-*`, `LGPL-3.0-*`, `MPL-2.0`, `EPL-2.0`, `CDDL-1.0`, `EUPL-1.2` | Excluded under strict Permissive-Only policy (dynamic linking / file-level copyleft obligations) |
| **Source-Available (Non-OSI)** | `BUSL-1.1` (Business Source License), `SSPL-1.0`, `Elastic-2.0`, `FSL-1.1-MIT`, `FSL-1.1-Apache-2.0` | Usage restrictions (e.g., bans offering as a managed service or competing product) |
| **Non-Commercial / Paid** | `CC-BY-NC-*`, `Proprietary`, `Commercial`, `Commons-Clause` | Not free for unrestricted commercial production use |
| **Unlicensed / Unknown** | `UNLICENSED`, `NOASSERTION`, `NONE`, missing `LICENSE` file | Default copyright applies — legally unusable without explicit grant |

## 3. Common Traps to Watch For

1. **`BSL-1.0` vs `BUSL-1.1`**:
   - `BSL-1.0` = Boost Software License 1.0 (**ALLOWED**).
   - `BUSL-1.1` = Business Source License 1.1 (**REJECTED**).
   Never confuse the two; always verify the actual `LICENSE` file text.
2. **Mid-History Relicensing**:
   Always inspect the `LICENSE` file at the **exact git tag / package version**
   being pinned, not `HEAD` of the default branch.
3. **Vendored Sub-Packages**:
   Check `THIRD_PARTY_NOTICES` or `vendor/` inside a candidate package for
   embedded copyleft or proprietary code.
