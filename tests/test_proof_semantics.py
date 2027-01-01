"""Focused tests for V3-01: proof levels must match oracle capability."""
from __future__ import annotations

import copy
import json
import unittest

from aegis.findings import TransitionError
from aegis.proof_harnesses import (
    IMPACT_PROOF_LEVEL,
    PROOF_CONTRACT_VERSION,
    _json_safe,
    _observable_digest,
    build_harness_contract,
    proof_plugin,
    verify_harness_payload,
)
from aegis.tools import ToolError
from tests.test_proof import ProofTestCase


def _valid_payload() -> dict:
    return build_harness_contract(
        {"cleanup": "sandbox_destroyed"},
        harness="xss_canary",
        url="http://127.0.0.1:8080/?q=x",
        control_url="",
        finding_id="fnd_1",
        rule_id="AEGIS-XSS-001",
        canary="AEGISCANARY01",
        impact_demonstrated=False,
        observations=["canary_tag_reflected_unescaped"],
        requests_made=1,
        control_result="baseline_not_required",
        impact_result="no_impact",
        proof_level="REPRODUCED",
    )


def _rehash(payload: dict, *, proof_level: str, impact: bool, impact_result: str) -> dict:
    plugin = proof_plugin(str(payload["plugin"]))
    payload["artifact_hashes"]["observable_sha256"] = _observable_digest(
        harness=str(payload["harness"]),
        url=str(payload["url"]),
        control_url=str(payload["control_url"]),
        finding_id=str(payload["finding_id"]),
        rule_id=str(payload["rule_id"]),
        canary=str(payload["canary"]),
        impact_demonstrated=impact,
        proof_level=proof_level,
        max_proof_level=plugin.max_proof_level,
        impact_capable=plugin.impact_capable,
        observations=list(payload["observations"]),
        requests_made=int(payload["requests_made"]),
        control_result=_json_safe(payload["control_result"]),
        impact_result=_json_safe(impact_result),
    )
    return payload


class ProofSemanticsTests(unittest.TestCase):
    def test_contract_version_bumped_and_weak_oracles_not_impact_capable(self) -> None:
        self.assertEqual(PROOF_CONTRACT_VERSION, "aegis-proof-v2")
        for name, max_level in (
            ("xss_canary", "REPRODUCED"),
            ("sql_canary", "REPRODUCED"),
            ("reflected_canary", "REPRODUCED"),
            ("auth_diff", "CORROBORATED"),
        ):
            plugin = proof_plugin(name)
            self.assertIsNotNone(plugin, name)
            self.assertFalse(plugin.impact_capable, name)
            self.assertEqual(plugin.max_proof_level, max_level, name)
        lab = proof_plugin("lab_demo")
        self.assertIsNotNone(lab)
        self.assertTrue(lab.impact_capable)
        self.assertEqual(lab.max_proof_level, IMPACT_PROOF_LEVEL)

    def test_weak_oracles_refuse_every_impact_claim_shape(self) -> None:
        cases = (
            ("xss_canary", "AEGIS-XSS-001", "http://127.0.0.1:8080/?q=x", ""),
            ("sql_canary", "AEGIS-SQL-001", "http://127.0.0.1:8080/?q=x", ""),
            ("reflected_canary", "AEGIS-XSS-001", "http://127.0.0.1:8080/?q=x", ""),
            ("auth_diff", "AEGIS-IDOR-001", "http://127.0.0.1:8080/probe", "http://127.0.0.1:8080/control"),
        )
        claims = (
            {"impact": True, "proof_level": "IMPACT_DEMONSTRATED", "impact_result": "impact_demonstrated"},
            {"impact": True, "proof_level": "REPRODUCED", "impact_result": "no_impact"},
            {"impact": False, "proof_level": "IMPACT_DEMONSTRATED", "impact_result": "impact_demonstrated"},
            {"impact": False, "proof_level": "REPRODUCED", "impact_result": "impact_demonstrated"},
        )
        for harness, rule_id, url, control_url in cases:
            for claim in claims:
                with self.subTest(harness=harness, claim=claim):
                    with self.assertRaises(ToolError) as ctx:
                        build_harness_contract(
                            {"cleanup": "sandbox_destroyed"},
                            harness=harness,
                            url=url,
                            control_url=control_url,
                            finding_id="fnd_1",
                            rule_id=rule_id,
                            canary="AEGISCANARY01",
                            impact_demonstrated=claim["impact"],
                            observations=["observed"],
                            requests_made=1,
                            control_result="recorded",
                            impact_result=claim["impact_result"],
                            proof_level=claim["proof_level"],
                        )
                    self.assertEqual(ctx.exception.code, "PROOF_IMPACT_UNSUPPORTED")

    def test_verify_rejects_weak_oracle_payload_with_valid_recomputed_hash(self) -> None:
        payload = _valid_payload()
        self.assertEqual(verify_harness_payload(payload), (True, ""))
        forged = copy.deepcopy(payload)
        forged.update(
            {
                "impact_demonstrated": True,
                "proof_level": "IMPACT_DEMONSTRATED",
                "impact_result": "impact_demonstrated",
            }
        )
        _rehash(
            forged,
            proof_level="IMPACT_DEMONSTRATED",
            impact=True,
            impact_result="impact_demonstrated",
        )
        ok, reason = verify_harness_payload(forged)
        self.assertFalse(ok)
        self.assertEqual(reason, "PROOF_IMPACT_UNSUPPORTED")

    def test_verify_rejects_forged_oracle_capability_metadata(self) -> None:
        payload = _valid_payload()
        payload["impact_capable"] = True
        payload["max_proof_level"] = "IMPACT_DEMONSTRATED"
        ok, reason = verify_harness_payload(payload)
        self.assertFalse(ok)
        self.assertEqual(reason, "PROOF_ORACLE_METADATA_INVALID")

    def test_verify_rejects_unknown_or_missing_proof_level(self) -> None:
        for value in (None, "IMPACT_DEMONSTRATED", "NONSENSE"):
            payload = _valid_payload()
            payload["proof_level"] = value
            ok, reason = verify_harness_payload(payload)
            self.assertFalse(ok)
            self.assertIn(reason, ("PROOF_LEVEL_INVALID", "PROOF_IMPACT_UNSUPPORTED"))


class ForgedHarnessRecordProofTests(ProofTestCase):
    def test_record_proof_rejects_forged_strong_hash_impact_payload(self) -> None:
        finding_id = self._validated_finding()
        payload = json.loads(self._harness_payload(finding_id))
        payload.update(
            {
                "impact_demonstrated": True,
                "proof_level": "IMPACT_DEMONSTRATED",
                "impact_result": "impact_demonstrated",
            }
        )
        _rehash(
            payload,
            proof_level="IMPACT_DEMONSTRATED",
            impact=True,
            impact_result="impact_demonstrated",
        )
        forged = json.dumps(payload).encode("utf-8")
        p1 = self._artifact(forged, action_id="act_forged_1", tool="proof.harness", actor="agent:prover")
        p2 = self._artifact(forged, action_id="act_forged_2", tool="proof.harness", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id,
                proof_level="IMPACT_DEMONSTRATED",
                actor="agent:proof_verifier",
                run_id="run_proof",
                verification_evidence_refs=[p1, p2],
                verification_action_id="act_forged_2",
                reason="FORGED_HARNESS_PROOF",
            )
        self.assertEqual(ctx.exception.code, "PROOF_EVIDENCE_INVALID")
        self.assertIn("PROOF_IMPACT_UNSUPPORTED", ctx.exception.message)
        finding = self.findings.get(finding_id)
        self.assertEqual(finding.status, "VALIDATED")
        self.assertEqual(finding.proof_level, "REPRODUCED")
        self.assertNotIn(p1, finding.evidence_refs)
        self.assertNotIn(p2, finding.verification_evidence_refs)


if __name__ == "__main__":
    unittest.main()
