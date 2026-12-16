#!/usr/bin/env python3
"""Zero-dependency SPDX license expression validator (Strict Permissive-Only).

Supports compound SPDX expressions with parentheses, AND, OR, and WITH operators.
Validates WITH exceptions against a strict safe-exception allowlist and rejects
any unrecognized characters or unknown licenses (fail-closed).

Exit codes:
  0 = ALLOWED
  1 = REJECTED
  3 = INVALID_INPUT / SYNTAX_ERROR
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any

PERMISSIVE_ALLOWLIST = {
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSD-3-Clause-Clear",
    "ISC",
    "0BSD",
    "Unlicense",
    "CC0-1.0",
    "Zlib",
    "BSL-1.0",  # Boost Software License 1.0 (NOT Business Source License BUSL-1.1)
}

# Canonical case-insensitive lookup for allowlisted SPDX IDs + common registry aliases
CANONICAL_ALLOWLIST = {lic.lower(): lic for lic in PERMISSIVE_ALLOWLIST}
COMMON_ALIASES = {
    "apache 2.0": "Apache-2.0",
    "apache2": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "mit license": "MIT",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "isc license": "ISC",
    "the unlicense": "Unlicense",
    "boost software license 1.0": "BSL-1.0",
}

# Strictly allowlisted non-restrictive SPDX exceptions for WITH clauses.
# Commercial/restrictive clauses like Commons-Clause are NEVER allowed.
SAFE_WITH_EXCEPTIONS = {
    "llvm-exception": "LLVM-exception",
    "gcc-exception-3.1": "GCC-exception-3.1",
    "classpath-exception-2.0": "Classpath-exception-2.0",
    "bison-exception-2.2": "Bison-exception-2.2",
    "autoconf-exception-2.0": "Autoconf-exception-2.0",
    "autoconf-exception-3.0": "Autoconf-exception-3.0",
    "swift-exception": "Swift-exception",
}

DENY_PREFIXES = (
    "GPL",
    "AGPL",
    "LGPL",
    "MPL",
    "EPL",
    "CDDL",
    "EUPL",
    "CPAL",
    "BUSL",
    "SSPL",
    "Elastic",
    "FSL",
    "CC-BY-NC",
    "CC-BY-SA",
    "Commons-Clause",
)

# Strict scanner: every non-whitespace character MUST match a valid token or fail.
TOKEN_SPEC = re.compile(r"\s*(?:(\()|(\))|([A-Za-z0-9.+_-]+)|(\S))")


def normalize_expression(expr: str) -> str:
    cleaned = expr.strip()
    # Replace multi-word common aliases per-branch (longest first) before tokenizing
    for alias, spdx in sorted(COMMON_ALIASES.items(), key=lambda kv: -len(kv[0])):
        cleaned = re.sub(rf"(?i)(?<![A-Za-z0-9_.-]){re.escape(alias)}(?![A-Za-z0-9_.-])", spdx, cleaned)
    # Support Rust/legacy slash syntax like "MIT/Apache-2.0" -> "MIT OR Apache-2.0"
    if "/" in cleaned and "://" not in cleaned:
        cleaned = re.sub(r"\s*/\s*", " OR ", cleaned)
    return cleaned


def tokenize_strict(expr: str) -> tuple[list[str], str | None]:
    tokens: list[str] = []
    pos = 0
    length = len(expr)
    while pos < length:
        m = TOKEN_SPEC.match(expr, pos)
        if not m:
            break
        if m.group(4) is not None:
            return [], f"Illegal character '{m.group(4)}' in SPDX expression"
        tok = m.group(1) or m.group(2) or m.group(3)
        if tok is not None:
            upper = tok.upper()
            if upper in ("AND", "OR", "WITH"):
                tokens.append(upper)
            else:
                tokens.append(tok)
        pos = m.end()
    return tokens, None


class SPDXParser:
    """Recursive-descent parser for SPDX license expressions."""

    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> tuple[bool, list[str], list[str], bool]:
        """Returns (allowed, elected_permissive, rejected_reasons, syntax_error)."""
        if not self.tokens:
            return False, [], ["Empty license expression"], True
        ok, allowed, rejected, syntax_err = self.parse_or()
        if self.peek() is not None:
            return False, [], [f"Unexpected token '{self.peek()}' in SPDX expression"], True
        return ok, allowed, rejected, syntax_err

    def parse_or(self) -> tuple[bool, list[str], list[str], bool]:
        left_ok, left_allowed, left_rejected, left_err = self.parse_and()
        while self.peek() == "OR":
            self.consume()
            right_ok, right_allowed, right_rejected, right_err = self.parse_and()
            if left_err or right_err:
                return False, [], left_rejected + right_rejected, True
            if left_ok or right_ok:
                allowed = (left_allowed if left_ok else []) + (right_allowed if right_ok else [])
                left_ok, left_allowed, left_rejected = True, allowed, []
            else:
                left_ok = False
                left_allowed = []
                left_rejected = left_rejected + right_rejected
        return left_ok, left_allowed, left_rejected, left_err

    def parse_and(self) -> tuple[bool, list[str], list[str], bool]:
        left_ok, left_allowed, left_rejected, left_err = self.parse_primary()
        while self.peek() == "AND":
            self.consume()
            right_ok, right_allowed, right_rejected, right_err = self.parse_primary()
            if left_err or right_err:
                return False, [], left_rejected + right_rejected, True
            left_ok = left_ok and right_ok
            left_allowed = left_allowed + right_allowed
            left_rejected = left_rejected + right_rejected
        return left_ok, left_allowed, left_rejected, left_err

    def parse_primary(self) -> tuple[bool, list[str], list[str], bool]:
        tok = self.peek()
        if tok == "(":
            self.consume()
            ok, allowed, rejected, err = self.parse_or()
            if self.peek() != ")":
                return False, [], ["Unclosed parenthesis in SPDX expression"], True
            self.consume()
            return ok, allowed, rejected, err
        if tok is None or tok in (")", "AND", "OR", "WITH"):
            return False, [], [f"Invalid SPDX syntax near '{tok}'"], True

        raw_lic = self.consume()
        canonical_lic = CANONICAL_ALLOWLIST.get(raw_lic.lower())

        if self.peek() == "WITH":
            self.consume()
            exc = self.peek()
            if exc is None or exc in ("(", ")", "AND", "OR", "WITH"):
                return False, [], [f"Missing exception identifier after '{raw_lic} WITH'"], True
            exc = self.consume()
            canonical_exc = SAFE_WITH_EXCEPTIONS.get(exc.lower())
            if canonical_lic and canonical_exc:
                return True, [f"{canonical_lic} WITH {canonical_exc}"], [], False
            reasons: list[str] = []
            if not canonical_lic:
                reasons.append(classify_rejection(raw_lic))
            if not canonical_exc:
                reasons.append(f"{raw_lic} WITH {exc} (exception '{exc}' is not in the safe-exception allowlist)")
            return False, [], reasons, False

        if canonical_lic:
            return True, [canonical_lic], [], False
        return False, [], [classify_rejection(raw_lic)], False


def classify_rejection(lic: str) -> str:
    upper = lic.upper()
    if upper in ("NOASSERTION", "NONE", "UNLICENSED", "UNKNOWN"):
        return f"{lic} (missing/unlicensed — legally unusable)"
    for prefix in DENY_PREFIXES:
        if lic.startswith(prefix) or upper.startswith(prefix.upper()):
            return f"{lic} (forbidden copyleft/source-available/non-commercial license)"
    return f"{lic} (not in strict permissive allowlist)"


def evaluate_expression(expr: str) -> dict[str, Any]:
    normalized = normalize_expression(expr)
    tokens, tok_err = tokenize_strict(normalized)
    if tok_err:
        return {
            "expression": expr.strip(),
            "verdict": "SYNTAX_ERROR",
            "elected_permissive": [],
            "rejected_reasons": [tok_err],
        }
    parser = SPDXParser(tokens)
    allowed, elected, rejected, syntax_err = parser.parse()
    verdict = "SYNTAX_ERROR" if syntax_err else ("ALLOWED" if allowed else "REJECTED")
    return {
        "expression": expr.strip(),
        "verdict": verdict,
        "elected_permissive": sorted(set(elected)) if verdict == "ALLOWED" else [],
        "rejected_reasons": sorted(set(rejected)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate an SPDX license expression against the strict permissive-only policy."
    )
    parser.add_argument("expression", help="SPDX license identifier or expression (e.g. 'MIT OR Apache-2.0')")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args()

    result = evaluate_expression(args.expression)
    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Expression : {result['expression']}")
        print(f"Verdict    : {result['verdict']}")
        if result["elected_permissive"]:
            print(f"Permissive : {', '.join(result['elected_permissive'])}")
        for reason in result["rejected_reasons"]:
            print(f"  [REJECT] {reason}")

    if result["verdict"] == "ALLOWED":
        return 0
    if result["verdict"] == "SYNTAX_ERROR":
        return 3
    return 1


if __name__ == "__main__":
    sys.exit(main())
