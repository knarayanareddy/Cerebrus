import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from aegis.egress import EgressGuard
from aegis.evidence import EvidenceStore
from aegis.models import Action, BudgetState, PolicyRequest, RoE, new_id
from aegis.policy import evaluate_action
from aegis.proof_harnesses import (
    PROOF_CONTRACT_VERSION,
    PROOF_HARNESS_TOOL,
    _HARNESS_SCRIPT,
    proof_plugin,
    register_proof_harness_tools,
    verify_harness_payload,
)
from aegis.roe import approve_roe
from aegis.scope import ScopeMatcher
from aegis.store import Store
from aegis.tools import ToolContext, ToolError, ToolRegistry

KEY = bytes(range(32))
NOW = "2026-12-28T12:00:00Z"


class _ReflectHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path == "/control":
            body = b"denied"
            status = 403
        elif parsed.path == "/probe":
            body = b"private data"
            status = 200
        else:
            q = parse_qs(parsed.query).get("q", [""])[0]
            c = parse_qs(parsed.query).get("callback", [""])[0]
            body = (q + c).encode()
            status = 200
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ProofHarnessToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "root")
        os.makedirs(self.root)
        Path(self.root, "app.py").write_text("print('x')\n", encoding="utf-8")
        self.store = Store(os.path.join(self.tmp.name, "p.db"))
        self.evidence = EvidenceStore(os.path.join(self.tmp.name, "ev"))
        roe = RoE(
            engagement_id="eng_p", tenant_id="default", assets_include=["127.0.0.1", "repo:local/test"],
            starts_at="2026-12-28T11:00:00Z", ends_at="2026-12-28T13:00:00Z",
            maximum_risk="R3", allowed_tools=[PROOF_HARNESS_TOOL],
        )
        self.roe = approve_roe(roe, KEY, "user_lead", now="2026-12-28T10:00:00Z")
        self.ctx = ToolContext(
            roe=self.roe, engagement_id="eng_p", asset_roots={"repo:local/test": self.root},
            evidence_store=self.evidence,
            egress=EgressGuard(ScopeMatcher(["127.0.0.1", "repo:local/test"], []), resolver=lambda h, p: ["127.0.0.1"]),
            store=self.store,
        )
        self.store.put(
            "findings", "fnd_1",
            {
                "finding_id": "fnd_1", "tenant_id": "default", "engagement_id": "eng_p",
                "asset": "repo:local/test", "status": "VALIDATED",
                "location": {"rule_id": "AEGIS-XSS-001"},
            },
            tenant_id="default", engagement_id="eng_p",
        )
        self.registry = ToolRegistry()
        register_proof_harness_tools(self.registry)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_manifest_is_r3_and_opt_in(self):
        manifest = self.registry.get(PROOF_HARNESS_TOOL)
        self.assertEqual(manifest.risk_tier, "R3")
        self.assertFalse(manifest.input_schema["additionalProperties"])
        self.assertIn("auth_diff", manifest.input_schema["properties"]["harness"]["enum"])
        self.assertIn("reflected_canary", manifest.input_schema["properties"]["harness"]["enum"])
        self.assertNotIn("oob_canary", manifest.input_schema["properties"]["harness"]["enum"])
        for name in ("xss_canary", "sql_canary", "reflected_canary", "auth_diff"):
            plugin = proof_plugin(name)
            self.assertFalse(plugin.impact_capable, name)
            self.assertIn(plugin.max_proof_level, ("CORROBORATED", "REPRODUCED"), name)
        self.assertEqual(proof_plugin("auth_diff").max_proof_level, "CORROBORATED")

    def test_policy_requires_strong_r3_approval_and_loopback(self):
        manifest = self.registry.get(PROOF_HARNESS_TOOL)
        params = {"asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "harness": "xss_canary", "finding_id": "fnd_1"}
        action = Action(id=new_id("act"), tenant_id="default", engagement_id="eng_p", objective_id="obj_1",
                        intent_id="int_1", tool=PROOF_HARNESS_TOOL, parameters=params, actor="agent:p")
        req = PolicyRequest(action=action, tool=manifest, roe=self.roe, roe_verified=True,
                            approvals=[], budget=BudgetState(started_at="2026-12-28T11:59:00Z"), now=NOW)
        decision = evaluate_action(req)
        self.assertEqual(decision.decision, "REQUIRE_APPROVAL")
        self.assertIn("R3_APPROVAL_REQUIRED", decision.reason_codes)
        bad = dict(params)
        bad["url"] = "http://example.com/"
        action2 = Action(id=new_id("act"), tenant_id="default", engagement_id="eng_p", objective_id="obj_1",
                         intent_id="int_1", tool=PROOF_HARNESS_TOOL, parameters=bad, actor="agent:p")
        req2 = PolicyRequest(action=action2, tool=manifest, roe=self.roe, roe_verified=True,
                             approvals=[], budget=BudgetState(started_at="2026-12-28T11:59:00Z"), now=NOW)
        decision2 = evaluate_action(req2)
        self.assertEqual(decision2.decision, "DENY")
        self.assertIn("LAB_ONLY_TARGET", decision2.reason_codes)

    def test_unsupported_and_non_loopback_fail_closed(self):
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "harness": "rce",
                "finding_id": "fnd_1",
            })
        self.assertEqual(ctx.exception.code, "PROOF_UNAVAILABLE")
        # The old in-band echo harness name is no longer advertised as OOB.
        with self.assertRaises(ToolError) as ctx_oob:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "harness": "oob_canary",
                "finding_id": "fnd_1",
            })
        self.assertEqual(ctx_oob.exception.code, "PROOF_UNAVAILABLE")
        with self.assertRaises(ToolError) as ctx2:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://example.com/", "harness": "xss_canary",
                "finding_id": "fnd_1",
            })
        self.assertEqual(ctx2.exception.code, "LAB_ONLY_TARGET")
        with self.assertRaises(ToolError) as ctx3:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "harness": "auth_diff",
                "finding_id": "fnd_1",
            })
        self.assertEqual(ctx3.exception.code, "MALFORMED_ACTION")
        with self.assertRaises(ToolError) as ctx4:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/",
                "control_url": "http://example.com/", "harness": "auth_diff", "finding_id": "fnd_1",
            })
        self.assertEqual(ctx4.exception.code, "LAB_ONLY_TARGET")

    def _put_finding(self, finding_id: str, rule_id: str, vuln_class: str = "access_control") -> None:
        self.store.put(
            "findings", finding_id,
            {
                "finding_id": finding_id, "tenant_id": "default", "engagement_id": "eng_p",
                "asset": "repo:local/test", "status": "VALIDATED",
                "vulnerability_class": vuln_class,
                "location": {"rule_id": rule_id},
            },
            tenant_id="default", engagement_id="eng_p",
        )

    def test_success_envelope_requires_cleanup_and_bounds_requests(self):
        self._put_finding("fnd_idor", "AEGIS-IDOR-001")
        fake = SimpleNamespace(
            exit_code=0,
            stdout=json.dumps({
                "impact_demonstrated": False, "proof_level": "CORROBORATED",
                "impact_result": "no_impact",
                "observations": ["probe_status=200;control_status=403"], "requests_made": 2,
            }),
            stderr="", timed_out=False, truncated=False, backend="unshare", network="loopback", cleanup="destroyed",
        )
        with mock.patch("aegis.proof_harnesses.run_sandboxed", return_value=fake) as runner:
            out = self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/probe",
                "control_url": "http://127.0.0.1:8080/control", "harness": "auth_diff",
                "finding_id": "fnd_idor", "canary": "AEGISCANARY01",
            })
        self.assertFalse(out["impact_demonstrated"])
        self.assertEqual(out["proof_level"], "CORROBORATED")
        self.assertEqual(out["max_proof_level"], "CORROBORATED")
        self.assertFalse(out["impact_capable"])
        self.assertEqual(out["cleanup"], "sandbox_destroyed")
        self.assertEqual(out["harness"], "auth_diff")
        self.assertEqual(out["rule_id"], "AEGIS-IDOR-001")
        self.assertEqual(out["contract_version"], PROOF_CONTRACT_VERSION)
        self.assertEqual(out["plugin"], "auth_diff")
        self.assertEqual(out["impact_result"], "no_impact")
        self.assertEqual(out["preconditions"], list(proof_plugin("auth_diff").preconditions))
        self.assertRegex(out["artifact_hashes"]["observable_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(verify_harness_payload(out), (True, ""))
        self.assertEqual(runner.call_args.kwargs["network"], "loopback")
        self.assertFalse(runner.call_args.kwargs["allow_insecure"])

        fake.stdout = json.dumps({"impact_demonstrated": False, "proof_level": "OBSERVED", "observations": [], "requests_made": 99})
        with mock.patch("aegis.proof_harnesses.run_sandboxed", return_value=fake):
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                    "asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "harness": "xss_canary",
                    "finding_id": "fnd_1",
                })
        self.assertEqual(ctx.exception.code, "PROOF_FAILED")

    def test_non_impact_oracle_cannot_claim_impact_from_sandbox_output(self):
        self._put_finding("fnd_idor", "AEGIS-IDOR-001")
        fake = SimpleNamespace(
            exit_code=0,
            stdout=json.dumps({
                "impact_demonstrated": True, "proof_level": "IMPACT_DEMONSTRATED",
                "impact_result": "impact_demonstrated", "observations": [], "requests_made": 2,
            }),
            stderr="", timed_out=False, truncated=False, backend="unshare", network="loopback", cleanup="destroyed",
        )
        with mock.patch("aegis.proof_harnesses.run_sandboxed", return_value=fake):
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                    "asset": "repo:local/test", "url": "http://127.0.0.1:8080/probe",
                    "control_url": "http://127.0.0.1:8080/control", "harness": "auth_diff",
                    "finding_id": "fnd_idor", "canary": "AEGISCANARY01",
                })
        self.assertEqual(ctx.exception.code, "PROOF_IMPACT_UNSUPPORTED")
        doc = self.store.get("findings", "fnd_idor") or {}
        self.assertEqual(doc.get("status"), "VALIDATED")
        self.assertNotIn("proof_level", doc)

    def test_harness_script_logic_against_loopback(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _ReflectHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            env = dict(os.environ)
            env.update({
                "AEGIS_HARNESS": "xss_canary",
                "AEGIS_CANARY": "AEGISCANARY01",
                "AEGIS_URL": f"http://127.0.0.1:{port}/reflect",
                "AEGIS_CONTROL_URL": "",
            })
            proc = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", _HARNESS_SCRIPT],
                                  env=env, capture_output=True, text=True, timeout=15)
            result = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertFalse(result["impact_demonstrated"])
            self.assertEqual(result["proof_level"], "REPRODUCED")
            self.assertEqual(result["impact_result"], "no_impact")
            self.assertIn("control_result", result)
            env.update({
                "AEGIS_HARNESS": "auth_diff",
                "AEGIS_URL": f"http://127.0.0.1:{port}/probe",
                "AEGIS_CONTROL_URL": f"http://127.0.0.1:{port}/control",
            })
            proc2 = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", _HARNESS_SCRIPT],
                                   env=env, capture_output=True, text=True, timeout=15)
            result2 = json.loads(proc2.stdout.strip().splitlines()[-1])
            self.assertFalse(result2["impact_demonstrated"])
            self.assertEqual(result2["proof_level"], "CORROBORATED")
            self.assertEqual(result2["impact_result"], "no_impact")
            self.assertIn("status_control", result2["control_result"])
            env.update({"AEGIS_HARNESS": "reflected_canary", "AEGIS_URL": f"http://127.0.0.1:{port}/reflect"})
            proc3 = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", _HARNESS_SCRIPT],
                                   env=env, capture_output=True, text=True, timeout=15)
            result3 = json.loads(proc3.stdout.strip().splitlines()[-1])
            self.assertFalse(result3["impact_demonstrated"])
            self.assertEqual(result3["proof_level"], "REPRODUCED")
            self.assertEqual(result3["impact_result"], "no_impact")
            self.assertIn("canary_reflected", result3["observations"])
        finally:
            server.shutdown()
            server.server_close()

    def test_harness_script_refuses_redirect_to_out_of_scope_port(self):
        hits: list[str] = []

        class _TargetB(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                hits.append(self.path)
                body = b"out-of-scope-hit"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server_b = ThreadingHTTPServer(("127.0.0.1", 0), _TargetB)
        threading.Thread(target=server_b.serve_forever, daemon=True).start()
        port_b = server_b.server_address[1]

        class _RedirectA(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                body = b"redirect"
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{port_b}/other")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server_a = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectA)
        threading.Thread(target=server_a.serve_forever, daemon=True).start()
        port_a = server_a.server_address[1]
        try:
            env = dict(os.environ)
            env.update({
                "AEGIS_HARNESS": "xss_canary",
                "AEGIS_CANARY": "AEGISCANARY01",
                "AEGIS_URL": f"http://127.0.0.1:{port_a}/redir",
                "AEGIS_CONTROL_URL": "",
            })
            proc = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", _HARNESS_SCRIPT],
                                  env=env, capture_output=True, text=True, timeout=15)
            result = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertFalse(result["impact_demonstrated"])
            self.assertEqual(result["proof_level"], "OBSERVED")
            self.assertEqual(result["impact_result"], "no_impact")
            self.assertEqual(hits, [])
        finally:
            server_a.shutdown()
            server_a.server_close()
            server_b.shutdown()
            server_b.server_close()

    def test_harness_must_match_finding_rule_and_class(self):
        # sql_canary is declared only for AEGIS-SQL-001; an XSS finding is rejected.
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "harness": "sql_canary",
                "finding_id": "fnd_1",
            })
        self.assertEqual(ctx.exception.code, "PROOF_UNAVAILABLE")
        # Rule matches but the finding vulnerability class is wrong.
        self._put_finding("fnd_xss_wrong_class", "AEGIS-XSS-001", vuln_class="sql_injection")
        with self.assertRaises(ToolError) as ctx2:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "harness": "xss_canary",
                "finding_id": "fnd_xss_wrong_class",
            })
        self.assertEqual(ctx2.exception.code, "PROOF_UNAVAILABLE")
        # auth_diff is reserved for the IDOR rule, not XSS/SQL/SECRET.
        with self.assertRaises(ToolError) as ctx3:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/probe",
                "control_url": "http://127.0.0.1:8080/control", "harness": "auth_diff",
                "finding_id": "fnd_1",
            })
        self.assertEqual(ctx3.exception.code, "PROOF_UNAVAILABLE")

    def test_missing_or_mismatched_finding_fails_closed(self):
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "harness": "xss_canary",
                "finding_id": "fnd_missing",
            })
        self.assertEqual(ctx.exception.code, "FINDING_NOT_FOUND")
        self.store.put(
            "findings", "fnd_other_tenant",
            {"finding_id": "fnd_other_tenant", "tenant_id": "tenant_b", "engagement_id": "eng_p",
             "asset": "repo:local/test", "location": {"rule_id": "AEGIS-XSS-001"}},
            tenant_id="tenant_b", engagement_id="eng_p",
        )
        with self.assertRaises(ToolError) as ctx2:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "harness": "xss_canary",
                "finding_id": "fnd_other_tenant",
            })
        self.assertEqual(ctx2.exception.code, "FINDING_NOT_FOUND")
        self.store.put(
            "findings", "fnd_other_asset",
            {"finding_id": "fnd_other_asset", "tenant_id": "default", "engagement_id": "eng_p",
             "asset": "repo:local/other", "location": {"rule_id": "AEGIS-XSS-001"}},
            tenant_id="default", engagement_id="eng_p",
        )
        with self.assertRaises(ToolError) as ctx3:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "harness": "xss_canary",
                "finding_id": "fnd_other_asset",
            })
        self.assertEqual(ctx3.exception.code, "FINDING_MISMATCH")


if __name__ == "__main__":
    unittest.main()
