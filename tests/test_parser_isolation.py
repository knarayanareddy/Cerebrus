"""V4-03: R0/R1 static parsing runs outside the trusted worker process."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aegis.egress import EgressGuard
from aegis.evidence import EvidenceStore
from aegis.sandbox import SandboxResult, SandboxUnavailable
from aegis.scope import ScopeMatcher
from aegis.tools import ToolContext, ToolError, default_registry
from tests.test_tools import make_roe


class _ScanCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="aegis-parser-iso-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "lab"
        self.root.mkdir()
        self.root.joinpath("app.py").write_text("def view(x):\n    return eval(x)\n", encoding="utf-8")
        roe = make_roe(["repo:local/lab"])
        self.ctx = ToolContext(
            roe=roe,
            engagement_id=roe.engagement_id,
            asset_roots={"repo:local/lab": str(self.root)},
            evidence_store=EvidenceStore(Path(self.tmp.name) / "evidence"),
            egress=EgressGuard(ScopeMatcher(roe.assets_include, roe.assets_exclude)),
        )
        self.registry = default_registry()


class ParserIsolationTests(_ScanCase):
    def test_code_scan_does_not_call_parent_scan_text(self) -> None:
        with mock.patch("aegis.tools.scan_text", side_effect=AssertionError("parent parser called")):
            out = self.registry.execute("code.scan", self.ctx, {"asset": "repo:local/lab", "path": "app.py"})
        rule_ids = [hit["rule_id"] for hit in out["findings"]]
        self.assertIn("AEGIS-CMD-001", rule_ids)
        self.assertIn("AEGIS-AST-EVAL-001", rule_ids)
        self.assertEqual(out["ruleset_version"], "1.1")

    def test_parser_timeout_fails_closed_without_killing_worker(self) -> None:
        timed_out = SandboxResult(
            exit_code=-9, stdout="", stderr="", timed_out=True, duration_ms=1,
            backend="unshare", network="none", truncated=False, cleanup="done",
        )
        with mock.patch("aegis.sandbox.run_sandboxed", return_value=timed_out):
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute("code.scan", self.ctx, {"asset": "repo:local/lab", "path": "app.py"})
        self.assertEqual(ctx.exception.code, "PARSER_TIMEOUT")
        # The trusted process is still alive and can serve a non-parser action.
        listing = self.registry.execute("source.list", self.ctx, {"asset": "repo:local/lab"})
        self.assertEqual(listing["files"], ["app.py"])

    def test_parser_child_crash_fails_closed(self) -> None:
        crashed = SandboxResult(
            exit_code=139, stdout="", stderr="segfault", timed_out=False, duration_ms=1,
            backend="unshare", network="none", truncated=False, cleanup="done",
        )
        with mock.patch("aegis.sandbox.run_sandboxed", return_value=crashed):
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute("code.scan", self.ctx, {"asset": "repo:local/lab", "path": "app.py"})
        self.assertEqual(ctx.exception.code, "PARSER_SANDBOX_FAILED")

    def test_remediation_uses_sandboxed_scanner_not_trusted_parser(self) -> None:
        import aegis.remediation as remediation
        self.assertFalse(hasattr(remediation, "ast"))
        self.assertFalse(hasattr(remediation, "scan_text"))
        self.assertTrue(callable(remediation.sandboxed_scan_text))

    def test_remediation_behavior_spec_fails_closed_on_timeout_or_crash(self) -> None:
        from types import SimpleNamespace

        from aegis import remediation
        from aegis.sandbox import SandboxUnavailable

        with mock.patch("aegis.sandbox.sandbox_mode", return_value="production"), mock.patch(
            "aegis.sandbox.run_sandboxed",
            return_value=SimpleNamespace(timed_out=True, exit_code=-1, truncated=False, stdout=""),
        ):
            with self.assertRaises(remediation.RemediationError) as ctx:
                remediation._behavior_spec("AEGIS-XSS-001", "x = 1\n", "sink", "x = 1")
            self.assertEqual(ctx.exception.code, "PARSER_TIMEOUT")
        with mock.patch("aegis.sandbox.sandbox_mode", return_value="production"), mock.patch(
            "aegis.sandbox.run_sandboxed",
            side_effect=SandboxUnavailable("SECCOMP_UNAVAILABLE", "no seccomp"),
        ):
            with self.assertRaises(remediation.RemediationError) as ctx:
                remediation._behavior_spec("AEGIS-XSS-001", "x = 1\n", "sink", "x = 1")
            self.assertEqual(ctx.exception.code, "PARSER_SANDBOX_UNAVAILABLE")

    def test_production_parser_requires_available_sandbox(self) -> None:
        with mock.patch.dict(os.environ, {"AEGIS_SANDBOX_MODE": "production"}, clear=False):
            with mock.patch(
                "aegis.sandbox.run_sandboxed",
                side_effect=SandboxUnavailable("SECCOMP_UNAVAILABLE", "seccomp missing"),
            ):
                with self.assertRaises(ToolError) as ctx:
                    self.registry.execute("code.scan", self.ctx, {"asset": "repo:local/lab", "path": "app.py"})
        self.assertEqual(ctx.exception.code, "PARSER_SANDBOX_UNAVAILABLE")
        self.assertIn("SECCOMP_UNAVAILABLE", ctx.exception.message)


if __name__ == "__main__":
    unittest.main()
