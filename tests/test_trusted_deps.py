"""Zero-dependency unit & regression test suite for trusted-deps scripts and hooks."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_mod(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestTrustedDepsSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cl = load_mod("cl", "skills/license-compliance/scripts/check_license.py")
        cls.ap = load_mod("ap", "skills/library-selection/scripts/audit_package.py")
        cls.ar = load_mod("ar", "skills/dependency-audit/scripts/audit_repo_deps.py")
        cls.cd = load_mod("cd", "skills/dependency-deprecation-audit/scripts/check_deprecation.py")
        cls.ct = load_mod("ct", "skills/dependency-trust/scripts/check_trust.py")
        cls.bp = load_mod("bp", "skills/library-selection/scripts/benchmark_peers.py")
        cls.ci = load_mod("ci", "skills/ci-supply-chain/scripts/audit_ci_pipelines.py")
        cls.cn = load_mod("cn", "skills/container-supply-chain/scripts/audit_containers.py")

    def test_json_configs_valid(self) -> None:
        for rel in (
            ".claude-plugin/marketplace.json",
            "hooks/antigravity-hooks.json",
            "hooks/claude-code-settings.json",
            "skills/ci-supply-chain/resources/renovate-cooldown.json",
        ):
            json.loads((ROOT / rel).read_text(encoding="utf-8"))

    def test_spdx_license_policy(self) -> None:
        self.assertEqual(self.cl.evaluate_expression("MIT")["verdict"], "ALLOWED")
        self.assertEqual(self.cl.evaluate_expression("MIT/Apache-2.0")["verdict"], "ALLOWED")
        self.assertEqual(self.cl.evaluate_expression("MIT License OR Apache Software License")["verdict"], "ALLOWED")
        self.assertEqual(self.cl.evaluate_expression("Apache-2.0 WITH LLVM-exception")["verdict"], "ALLOWED")
        self.assertEqual(self.cl.evaluate_expression("BSL-1.0")["verdict"], "ALLOWED")

        self.assertEqual(self.cl.evaluate_expression("Apache-2.0 WITH Commons-Clause")["verdict"], "REJECTED")
        self.assertEqual(self.cl.evaluate_expression("MIT WITH Evil-Restriction")["verdict"], "REJECTED")
        self.assertEqual(self.cl.evaluate_expression("BUSL-1.1")["verdict"], "REJECTED")
        self.assertEqual(self.cl.evaluate_expression("LGPL-3.0-only")["verdict"], "REJECTED")
        res_and = self.cl.evaluate_expression("MIT AND GPL-3.0-only")
        self.assertEqual(res_and["verdict"], "REJECTED")
        self.assertEqual(res_and["elected_permissive"], [])

        self.assertEqual(self.cl.evaluate_expression("MIT WITH")["verdict"], "SYNTAX_ERROR")
        self.assertEqual(self.cl.evaluate_expression("MIT!")["verdict"], "SYNTAX_ERROR")

    def test_audit_package_fail_closed_and_go_escape(self) -> None:
        self.assertEqual(self.ap.go_proxy_escape("github.com/Azure/azure-sdk"), "github.com/!azure/azure-sdk")
        self.assertEqual(self.ap.extract_github_repo("https://github.com/org/repo#readme"), "org/repo")
        res_ok = self.ap.evaluate_hard_gates(
            {"license": "MIT OR Apache-2.0", "deprecated": False},
            {"license_spdx": "NOASSERTION", "archived": False},
            {"count": 0},
        )
        self.assertEqual(res_ok["verdict"], "PASS_HARD_GATES")
        res_err = self.ap.evaluate_hard_gates({"license": "MIT", "deprecated": False}, None, {"error": "timeout"})
        self.assertEqual(res_err["verdict"], "ERROR")
        res_norepo = self.ap.evaluate_hard_gates({"license": "MIT", "deprecated": False}, None, {"count": 0})
        self.assertEqual(res_norepo["verdict"], "REVIEW")

    def test_deprecation_fail_closed_and_critical_eol(self) -> None:
        self.assertEqual(self.cd.classify({"error": "timeout"}, None, {"error": "no ver"}, 540)[0], "ERROR")
        self.assertEqual(
            self.cd.classify({"deprecated": True, "reason": "old"}, None, {"count": 1, "ids": ["GHSA-1"]}, 540)[0],
            "CRITICAL_EOL",
        )

    def test_trust_anti_spoofing_and_bot_filtering(self) -> None:
        now = dt.datetime.now(dt.timezone.utc)
        old = (now - dt.timedelta(days=500)).isoformat()
        recent = (now - dt.timedelta(days=5)).isoformat()
        day1 = (now - dt.timedelta(days=1)).isoformat()

        # Day-1 spoofed org capped at EARLY_STAGE
        spoof = self.ct.evaluate_trust(
            {"archived": False, "disabled": False, "owner": {"type": "Organization"}, "created_at": day1, "pushed_at": day1},
            [{"login": "a", "type": "User", "contributions": 10}, {"login": "b", "type": "User", "contributions": 10}],
            [{"tag_name": f"v1.0.{i}"} for i in range(5)],
            has_ci=True,
            has_security_md=True,
        )
        self.assertEqual(spoof["tier"], "EARLY_STAGE")

        # Single-author Org Sybil blocked from COMMUNITY_MATURE
        sybil = self.ct.evaluate_trust(
            {"archived": False, "disabled": False, "owner": {"type": "Organization"}, "created_at": old, "pushed_at": recent},
            [{"login": "solo", "type": "User", "contributions": 50}, {"login": "dependabot[bot]", "type": "Bot", "contributions": 40}],
            [{"tag_name": f"v1.0.{i}"} for i in range(5)],
            has_ci=True,
            has_security_md=True,
        )
        self.assertEqual(sybil["metrics"]["human_contributors_sampled"], 1)
        self.assertEqual(sybil["tier"], "EARLY_STAGE")

    def test_peer_benchmark_eligibility_and_fail_closed(self) -> None:
        good_trust = {
            "tier": "PRODUCTION_GRADE",
            "metrics": {"stars": 5000, "owner_type": "Organization", "human_contributors_sampled": 15, "top1_commit_share_pct": 40.0, "has_ci": True, "has_security_md": True, "age_days": 1500, "push_age_days": 10, "archived": False},
        }
        hobby_trust = {
            "tier": "HOBBY_OR_UNMAINTAINED",
            "metrics": {"stars": 40, "owner_type": "User", "human_contributors_sampled": 1, "top1_commit_share_pct": 100.0, "has_ci": False, "has_security_md": False, "age_days": 200, "push_age_days": 400, "archived": False},
        }
        hobby = self.bp.score_candidate(ecosystem="npm", package="jdoe-lib", registry={"latest_version": "0.1.0", "deprecated": False, "license": "MIT"}, trust=hobby_trust, osv={"count": 0}, downloads=200, license_ok=True)
        gpl_peer = self.bp.score_candidate(ecosystem="npm", package="gpl-giant", registry={"latest_version": "5.0.0", "deprecated": False, "license": "GPL-3.0-only"}, trust=good_trust, osv={"count": 0}, downloads=50000000, license_ok=False)
        clean_peer = self.bp.score_candidate(ecosystem="npm", package="mit-std", registry={"latest_version": "2.0.0", "deprecated": False, "license": "MIT"}, trust=good_trust, osv={"count": 0}, downloads=5000000, license_ok=True)
        err_pkg = self.bp.score_candidate(ecosystem="npm", package="broken", registry={"error": "HTTP 403"}, trust=None, osv={"error": "timeout"}, downloads=None, license_ok=None)

        d1 = self.bp.classify_benchmark(hobby, [gpl_peer, clean_peer])
        self.assertEqual(d1["verdict"], "HOBBY_OR_NICHE_CHOICE")
        self.assertEqual(d1["recommended_standard"], "mit-std")
        self.assertEqual(self.bp.classify_benchmark(err_pkg, [clean_peer])["verdict"], "ERROR")
        self.assertEqual(self.bp.classify_benchmark(hobby, [err_pkg])["verdict"], "ERROR")

    def test_repo_ci_and_container_scanners(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "requirements.txt").write_text("--trusted-host evil.local\npkg @ git+https://github.com/a/b@v1.0.0\n", encoding="utf-8")
            rep = self.ar.discover_and_scan(p, online=False)
            self.assertEqual(rep["risk_posture"], "CRITICAL")

            (p / "Dockerfile").write_text("FROM node:18\nRUN curl -sSL https://x | bash\n", encoding="utf-8")
            cn_rep = self.cn.audit_repo_containers(p)
            self.assertEqual(cn_rep["risk_posture"], "CRITICAL")

            wf_dir = p / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text("on: push\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n", encoding="utf-8")
            ci_rep = self.ci.audit_repo_ci(p)
            self.assertEqual(ci_rep["risk_posture"], "HIGH")

    def test_pretooluse_hook_antigravity_and_claude(self) -> None:
        hook_script = str(ROOT / "hooks" / "pretooluse_dep_guard.py")

        def run_hook(payload: dict, extra_env: dict | None = None) -> dict:
            env = os.environ.copy()
            if extra_env:
                env.update(extra_env)
            proc = subprocess.run([sys.executable, hook_script], input=json.dumps(payload), text=True, capture_output=True, env=env, check=True)
            return json.loads(proc.stdout)

        self.assertEqual(run_hook({"toolCall": {"name": "run_command", "args": {"CommandLine": "npm install moment"}}})["decision"], "deny")
        self.assertEqual(run_hook({"toolCall": {"name": "run_command", "args": {"CommandLine": "npm install zod"}}})["decision"], "force_ask")
        self.assertEqual(run_hook({"toolCall": {"name": "run_command", "args": {"CommandLine": "go test ./..."}}})["decision"], "allow")
        self.assertEqual(run_hook({"tool_name": "Bash", "tool_input": {"command": "cargo add serde_yml"}})["hookSpecificOutput"]["permissionDecision"], "deny")


if __name__ == "__main__":
    unittest.main()
