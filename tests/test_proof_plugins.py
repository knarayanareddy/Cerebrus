"""Tests for V2-11 proof plugin contracts and harness evidence validation."""
from __future__ import annotations

import copy
import json
import unittest


from aegis.findings import TransitionError
from aegis.tools import ToolError
from aegis.proof_harnesses import (
    PROOF_CONTRACT_VERSION,
    PROOF_PLUGINS,
    SUPPORTED_HARNESSES,
    build_harness_contract,
    plugin_contract_summary,
    proof_plugin,
    proof_plugin_for_tool,
    verify_harness_payload,
)
from tests.test_proof import ProofTestCase


class ProofPluginRegistryTests(unittest.TestCase):
    def test_every_harness_and_lab_demo_declares_a_contract(self) -> None:
        for name in sorted(SUPPORTED_HARNESSES):
            plugin = proof_plugin(name)
            self.assertIsNotNone(plugin, name)
            self.assertEqual(plugin.name, name)
            self.assertEqual(plugin.tool, "proof.harness")
            self.assertTrue(plugin.preconditions)
            self.assertEqual(plugin.cleanup_requirement, "sandbox_destroyed")
            self.assertTrue(plugin.evidence_fields)
            summary = plugin_contract_summary(plugin)
            self.assertEqual(summary["contract_version"], PROOF_CONTRACT_VERSION)
            self.assertIn("control", summary)
            self.assertIn("exploit", summary)
            self.assertFalse(summary["impact_capable"], name)
            self.assertIn(summary["max_proof_level"], ("CORROBORATED", "REPRODUCED"), name)
        lab = proof_plugin("lab_demo")
        self.assertIsNotNone(lab)
        self.assertEqual(lab.tool, "proof.lab_demo")
        self.assertIn("AEGIS-XSS-001", lab.rule_ids)
        self.assertIn("impact_demonstrated", lab.evidence_fields)
        self.assertIsNone(proof_plugin("rce"))
        self.assertIsNone(proof_plugin_for_tool("proof.harness", "AEGIS-UNKNOWN-999"))
        self.assertIs(proof_plugin_for_tool("proof.lab_demo", "AEGIS-XSS-001"), lab)
        self.assertEqual(proof_plugin("xss_canary").rule_ids, ("AEGIS-XSS-001",))
        self.assertEqual(proof_plugin("sql_canary").rule_ids, ("AEGIS-SQL-001",))
        self.assertEqual(proof_plugin("reflected_canary").rule_ids, ("AEGIS-XSS-001",))
        self.assertEqual(proof_plugin("auth_diff").rule_ids, ("AEGIS-IDOR-001",))


class HarnessContractVerificationTests(unittest.TestCase):
    def _valid_payload(self, **overrides) -> dict:
        base = {
            "impact_demonstrated": False,
            "proof_level": "REPRODUCED",
            "impact_result": "no_impact",
            "cleanup": "sandbox_destroyed",
            "rule_id": "AEGIS-XSS-001",
            "asset": "repo:local/vulnlab",
            "finding_id": "fnd_1",
            "canary": "AEGISCANARY01",
        }
        base.update(overrides)
        return build_harness_contract(
            base,
            harness="xss_canary",
            url="http://127.0.0.1:8080/?q=x",
            control_url="",
            finding_id=str(base.get("finding_id") or ""),
            rule_id=str(base.get("rule_id") or ""),
            canary=str(base.get("canary") or ""),
            impact_demonstrated=False,
            observations=["canary_tag_reflected_unescaped"],
            requests_made=1,
            control_result="baseline_not_required",
            impact_result="no_impact",
            proof_level=str(base.get("proof_level") or "REPRODUCED"),
        )

    def test_valid_payload_verifies(self) -> None:
        payload = self._valid_payload()
        self.assertEqual(verify_harness_payload(payload), (True, ""))
        self.assertEqual(payload["contract_version"], PROOF_CONTRACT_VERSION)
        self.assertEqual(payload["proof_level"], "REPRODUCED")
        self.assertEqual(payload["max_proof_level"], "REPRODUCED")
        self.assertFalse(payload["impact_capable"])
        self.assertRegex(payload["artifact_hashes"]["observable_sha256"], r"^[0-9a-f]{64}$")

    def test_missing_or_tampered_contract_fields_fail_closed(self) -> None:
        valid = self._valid_payload()
        cases: list[tuple[dict, str]] = []
        for field in ("contract_version", "plugin", "preconditions", "control_result",
                      "impact_result", "proof_level", "max_proof_level", "impact_capable",
                      "cleanup", "artifact_hashes", "observations"):
            broken = copy.deepcopy(valid)
            broken.pop(field)
            cases.append((broken, f"missing {field}"))
        tampered = copy.deepcopy(valid)
        tampered["observations"] = ["tampered"]
        cases.append((tampered, "tampered observations"))
        tampered_hash = copy.deepcopy(valid)
        tampered_hash["artifact_hashes"]["observable_sha256"] = "0" * 64
        cases.append((tampered_hash, "tampered hash"))
        wrong_pre = copy.deepcopy(valid)
        wrong_pre["preconditions"] = ["short"]
        cases.append((wrong_pre, "wrong preconditions"))
        bad_impact = copy.deepcopy(valid)
        bad_impact["impact_result"] = "impact_demonstrated"
        cases.append((bad_impact, "impact_result mismatch"))
        bad_level = copy.deepcopy(valid)
        bad_level["proof_level"] = "IMPACT_DEMONSTRATED"
        cases.append((bad_level, "impact proof level on weak oracle"))
        for payload, label in cases:
            ok, reason = verify_harness_payload(payload)
            self.assertFalse(ok, label)
            self.assertTrue(reason, label)
        self.assertFalse(verify_harness_payload([])[0])

    def test_plugin_rule_mismatch_fails_closed(self) -> None:
        with self.assertRaises(ToolError) as ctx:
            build_harness_contract(
                {"impact_demonstrated": False, "proof_level": "REPRODUCED", "cleanup": "sandbox_destroyed"},
                harness="sql_canary", url="http://127.0.0.1:8080/", control_url="",
                finding_id="fnd_1", rule_id="AEGIS-XSS-001", canary="AEGISCANARY01",
                impact_demonstrated=False, observations=["x"], requests_made=2,
                control_result={"rows_control": 0}, impact_result="no_impact",
                proof_level="REPRODUCED",
            )
        self.assertEqual(ctx.exception.code, "PROOF_UNAVAILABLE")
        valid = self._valid_payload()
        valid["rule_id"] = "AEGIS-SQL-001"
        ok, reason = verify_harness_payload(valid)
        self.assertFalse(ok)
        self.assertEqual(reason, "PROOF_PLUGIN_RULE_MISMATCH")


class HarnessRecordProofTests(ProofTestCase):
    def test_harness_missing_contract_is_rejected(self) -> None:
        finding_id = self._validated_finding()
        p1 = self._artifact(self._proof_payload(finding_id), action_id="act_h1",
                            tool="proof.harness", actor="agent:prover")
        p2 = self._artifact(self._proof_payload(finding_id), action_id="act_h2",
                            tool="proof.harness", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
            )
        self.assertEqual(ctx.exception.code, "PROOF_EVIDENCE_INVALID")
        self.assertIn("PROOF_CONTRACT_VERSION_INVALID", ctx.exception.message)

    def test_harness_tampered_hash_is_rejected(self) -> None:
        finding_id = self._validated_finding()
        payload = json.loads(self._harness_payload(finding_id))
        payload["observations"] = ["tampered after hash"]
        tampered = json.dumps(payload).encode("utf-8")
        p1 = self._artifact(tampered, action_id="act_h1", tool="proof.harness", actor="agent:prover")
        p2 = self._artifact(self._harness_payload(finding_id), action_id="act_h2",
                            tool="proof.harness", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
            )
        self.assertEqual(ctx.exception.code, "PROOF_EVIDENCE_INVALID")
        self.assertIn("PROOF_ARTIFACT_HASH_MISMATCH", ctx.exception.message)

    def test_harness_failed_cleanup_is_rejected(self) -> None:
        finding_id = self._validated_finding()
        payload = json.loads(self._harness_payload(finding_id))
        payload["cleanup"] = "partial"
        bad = json.dumps(payload).encode("utf-8")
        p1 = self._artifact(bad, action_id="act_h1", tool="proof.harness", actor="agent:prover")
        p2 = self._artifact(bad, action_id="act_h2", tool="proof.harness", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
            )
        self.assertEqual(ctx.exception.code, "PROOF_EVIDENCE_INVALID")
        self.assertIn("cleanup not verified", ctx.exception.message)

    def test_record_proof_rejects_wrong_plugin_for_finding_rule(self) -> None:
        finding_id = self._validated_finding()
        payload = json.loads(self._harness_payload(finding_id))
        payload["plugin"] = "sql_canary"
        payload["harness"] = "sql_canary"
        bad = json.dumps(payload).encode("utf-8")
        p1 = self._artifact(bad, action_id="act_h1", tool="proof.harness", actor="agent:prover")
        p2 = self._artifact(bad, action_id="act_h2", tool="proof.harness", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
            )
        self.assertEqual(ctx.exception.code, "PROOF_EVIDENCE_INVALID")
        self.assertIn("PROOF_PLUGIN_RULE_MISMATCH", ctx.exception.message)

    def test_record_proof_rejects_finding_class_mismatch(self) -> None:
        finding_id = self._validated_finding()
        doc = self.store.get("findings", finding_id)
        doc["vulnerability_class"] = "sql_injection"
        self.store.put("findings", finding_id, doc, tenant_id="default", engagement_id="eng_proof")
        p1 = self._artifact(self._harness_payload(finding_id), action_id="act_h1",
                            tool="proof.harness", actor="agent:prover")
        p2 = self._artifact(self._harness_payload(finding_id), action_id="act_h2",
                            tool="proof.harness", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
            )
        self.assertEqual(ctx.exception.code, "PROOF_EVIDENCE_INVALID")
        self.assertIn("PROOF_PLUGIN_CLASS_MISMATCH", ctx.exception.message)

    def test_lab_demo_prepare_declares_plugin_contract(self) -> None:
        finding_id = self._validated_finding()
        prepared = self._runner().prepare(finding_id)
        contract = prepared["proof_contract"]
        self.assertEqual(contract["contract_version"], PROOF_CONTRACT_VERSION)
        self.assertEqual(contract["plugin"], "lab_demo")
        self.assertIn("preconditions", contract)
        self.assertIn("control", contract)
        self.assertIn("exploit", contract)
        self.assertIn("evidence_fields", contract)
        self.assertTrue(contract["impact_capable"])
        self.assertEqual(contract["max_proof_level"], "IMPACT_DEMONSTRATED")


if __name__ == "__main__":
    unittest.main()
