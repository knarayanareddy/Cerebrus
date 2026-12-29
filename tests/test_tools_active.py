"""Tests for the R2/R3 tool handlers (proof.lab_demo constraints)."""
from __future__ import annotations

import shutil
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aegis.egress import EgressGuard
from aegis.evidence import EvidenceStore
from aegis.models import RoE
from aegis.roe import approve_roe, generate_key
from aegis.sandbox import probe_sandbox
from aegis.scope import ScopeMatcher
from aegis.store import Store
from aegis.tools import ToolContext, ToolError, default_registry
from aegis.tools_active import LAB_APP_SHA256

REPO_ROOT = Path(__file__).resolve().parent.parent
LAB_ROOT = (REPO_ROOT / "labs" / "vulnerable_app").resolve()
LAB_SECRET = "sk-lab-not-a-real-key-0123456789"
UNSHARE_OK = probe_sandbox().get("backend") == "unshare"


class ProofLabDemoToolTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-labdemo-test-"))
        now = datetime.now(timezone.utc)
        roe = RoE(
            engagement_id="eng_proof_tool",
            assets_include=["127.0.0.1", "repo:local/vulnlab", "repo:local/fake"],
            starts_at=now.isoformat(),
            ends_at=(now + timedelta(hours=1)).isoformat(),
            maximum_risk="R3",
            allowed_tools=["proof.lab_demo", "browser.session"],
        )
        key = generate_key()
        self.roe = approve_roe(roe, key, "user_ops")
        self.store = Store(self.tmp / "aegis.db")
        self.evidence = EvidenceStore(self.tmp / "evidence")
        fake_root = self.tmp / "fake_app"
        fake_root.mkdir()
        (fake_root / "app.py").write_text("print('not the lab')\n", encoding="utf-8")
        self.ctx = ToolContext(
            roe=self.roe,
            engagement_id=roe.engagement_id,
            asset_roots={"repo:local/vulnlab": str(LAB_ROOT), "repo:local/fake": str(fake_root)},
            evidence_store=self.evidence,
            egress=EgressGuard(ScopeMatcher(["127.0.0.1", "repo:local/vulnlab", "repo:local/fake"], []), resolver=lambda h, p: ["127.0.0.1"]),
            store=self.store,
        )
        self.registry = default_registry()

    def tearDown(self) -> None:
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _params(self, **overrides) -> dict:
        params = {
            "asset": "repo:local/vulnlab",
            "url": "http://127.0.0.1:8080/",
            "rule_id": "AEGIS-XSS-001",
            "finding_id": "fnd_labtest",
            "source_sha256": LAB_APP_SHA256,
        }
        params.update(overrides)
        return params

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_xss_proof_demonstrates_impact_with_canary(self) -> None:
        result = self.registry.execute(
            "proof.lab_demo",
            self.ctx,
            self._params(canary="AEGISPROOF01"),
        )
        self.assertTrue(result["impact_demonstrated"])
        self.assertEqual(result["proof_level"], "IMPACT_DEMONSTRATED")
        self.assertEqual(result["rule_id"], "AEGIS-XSS-001")
        self.assertEqual(result["canary"], "AEGISPROOF01")
        self.assertEqual(result["cleanup"], "sandbox_destroyed")
        self.assertEqual(result["finding_id"], "fnd_labtest")
        self.assertEqual(result["source_sha256"], LAB_APP_SHA256)
        self.assertEqual(result["backend"], "unshare")
        self.assertLessEqual(result["requests_made"], 4)
        self.assertIn("canary_tag_reflected_unescaped", result["observations"])

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_secret_proof_never_returns_secret_value(self) -> None:
        result = self.registry.execute(
            "proof.lab_demo",
            self.ctx,
            self._params(rule_id="AEGIS-SECRET-001"),
        )
        self.assertTrue(result["impact_demonstrated"])
        self.assertEqual(result["proof_level"], "IMPACT_DEMONSTRATED")
        self.assertIn("api_key_value_redacted", result["observations"])
        import json

        serialized = json.dumps(result)
        self.assertNotIn(LAB_SECRET, serialized)
        self.assertNotIn("sk-lab", serialized)

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_sql_proof_demonstrates_injection(self) -> None:
        result = self.registry.execute(
            "proof.lab_demo",
            self.ctx,
            self._params(rule_id="AEGIS-SQL-001"),
        )
        self.assertTrue(result["impact_demonstrated"])
        self.assertEqual(result["requests_made"], 2)
        joined = " ".join(result["observations"])
        self.assertIn("injected_query_rows=2", joined)
        self.assertIn("control_rows=0", joined)

    def test_unsupported_rule_is_rejected(self) -> None:
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute(
                "proof.lab_demo",
                self.ctx,
                self._params(rule_id="AEGIS-CMD-001"),
            )
        self.assertEqual(ctx.exception.code, "PROOF_UNAVAILABLE")

    def test_non_loopback_target_is_rejected(self) -> None:
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute(
                "proof.lab_demo",
                self.ctx,
                self._params(url="http://example.com/"),
            )
        self.assertEqual(ctx.exception.code, "LAB_ONLY_TARGET")

    def test_non_lab_application_is_rejected(self) -> None:
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute(
                "proof.lab_demo",
                self.ctx,
                self._params(asset="repo:local/fake"),
            )
        self.assertEqual(ctx.exception.code, "LAB_APP_REQUIRED")

    def test_unknown_or_bad_parameters_are_rejected(self) -> None:
        bad_cases = [
            (self._params(extra=1), "MALFORMED_ACTION"),
            (self._params(canary="x"), "MALFORMED_ACTION"),
            (self._params(url="ftp://127.0.0.1/x"), "MALFORMED_TARGET"),
            ({k: v for k, v in self._params().items() if k != "finding_id"}, "MALFORMED_ACTION"),
            ({k: v for k, v in self._params().items() if k != "source_sha256"}, "MALFORMED_ACTION"),
            (self._params(finding_id="bad id!"), "MALFORMED_ACTION"),
            (self._params(source_sha256="not-hex"), "MALFORMED_ACTION"),
            (self._params(source_sha256="0" * 64), "LAB_APP_HASH_MISMATCH"),
        ]
        for parameters, expected in bad_cases:
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute("proof.lab_demo", self.ctx, parameters)
            self.assertEqual(ctx.exception.code, expected, parameters)

    def test_tampered_lab_app_hash_is_rejected(self) -> None:
        tampered = self.tmp / "tampered_lab"
        shutil.copytree(LAB_ROOT, tampered)
        app = tampered / "app.py"
        app.write_text(app.read_text(encoding="utf-8") + "\n# tampered copy\n", encoding="utf-8")
        scope = ScopeMatcher(["127.0.0.1", "repo:local/tampered"], [])
        ctx = ToolContext(
            roe=self.roe, engagement_id=self.roe.engagement_id,
            asset_roots={"repo:local/tampered": str(tampered)},
            evidence_store=self.evidence,
            egress=EgressGuard(scope, resolver=lambda h, p: ["127.0.0.1"]),
            store=self.store,
        )
        with self.assertRaises(ToolError) as exc:
            self.registry.execute(
                "proof.lab_demo", ctx,
                self._params(asset="repo:local/tampered"),
            )
        self.assertEqual(exc.exception.code, "LAB_APP_HASH_MISMATCH")


if __name__ == "__main__":
    unittest.main()
