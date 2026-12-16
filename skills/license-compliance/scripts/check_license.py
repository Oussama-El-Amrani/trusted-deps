#!/usr/bin/env python3
"""Zero-dependency SPDX license expression validator (Strict Permissive-Only).

Supports compound SPDX expressions with parentheses, AND, OR, and WITH operators.
Exit code 0 = ALLOWED, exit code 1 = REJECTED.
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

TOKEN_RE = re.compile(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[A-Za-z0-9.+_-]+")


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

    def parse(self) -> tuple[bool, list[str], list[str]]:
        if not self.tokens:
            return False, [], ["Empty license expression"]
        result = self.parse_or()
        if self.peek() is not None:
            return False, [], [f"Unexpected token '{self.peek()}' in SPDX expression"]
        return result

    def parse_or(self) -> tuple[bool, list[str], list[str]]:
        left_ok, left_allowed, left_rejected = self.parse_and()
        while self.peek() == "OR":
            self.consume()
            right_ok, right_allowed, right_rejected = self.parse_and()
            if left_ok or right_ok:
                allowed = (left_allowed if left_ok else []) + (right_allowed if right_ok else [])
                left_ok, left_allowed, left_rejected = True, allowed, []
            else:
                left_ok = False
                left_allowed = []
                left_rejected = left_rejected + right_rejected
        return left_ok, left_allowed, left_rejected

    def parse_and(self) -> tuple[bool, list[str], list[str]]:
        left_ok, left_allowed, left_rejected = self.parse_primary()
        while self.peek() == "AND":
            self.consume()
            right_ok, right_allowed, right_rejected = self.parse_primary()
            left_ok = left_ok and right_ok
            left_allowed = left_allowed + right_allowed
            left_rejected = left_rejected + right_rejected
        return left_ok, left_allowed, left_rejected

    def parse_primary(self) -> tuple[bool, list[str], list[str]]:
        tok = self.peek()
        if tok == "(":
            self.consume()
            res = self.parse_or()
            if self.peek() != ")":
                return False, [], ["Unclosed parenthesis in SPDX expression"]
            self.consume()
            return res
        if tok is None or tok in (")", "AND", "OR", "WITH"):
            return False, [], [f"Invalid SPDX syntax near '{tok}'"]
        lic = self.consume()
        if self.peek() == "WITH":
            self.consume()
            exc = self.consume() if self.peek() else "UNKNOWN"
            # Base license must still be strictly permissive; flag exceptions for review if non-standard.
            if lic in PERMISSIVE_ALLOWLIST:
                return True, [f"{lic} WITH {exc}"], []
            return False, [], [f"{lic} WITH {exc} (base license not permissive)"]
        if lic in PERMISSIVE_ALLOWLIST:
            return True, [lic], []
        return False, [], [classify_rejection(lic)]


def classify_rejection(lic: str) -> str:
    upper = lic.upper()
    if upper in ("NOASSERTION", "NONE", "UNLICENSED", "UNKNOWN"):
        return f"{lic} (missing/unlicensed — legally unusable)"
    for prefix in DENY_PREFIXES:
        if lic.startswith(prefix) or upper.startswith(prefix.upper()):
            return f"{lic} (forbidden copyleft/source-available/non-commercial license)"
    return f"{lic} (not in strict permissive allowlist)"


def evaluate_expression(expr: str) -> dict[str, Any]:
    cleaned = expr.strip()
    tokens = TOKEN_RE.findall(cleaned)
    parser = SPDXParser(tokens)
    allowed, elected, rejected = parser.parse()
    return {
        "expression": cleaned,
        "verdict": "ALLOWED" if allowed else "REJECTED",
        "elected_permissive": sorted(set(elected)),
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

    return 0 if result["verdict"] == "ALLOWED" else 1


if __name__ == "__main__":
    sys.exit(main())
