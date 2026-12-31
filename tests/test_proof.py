"""Tests for FindingService.record_proof and ProofRunner (R3 independent proof)."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aegis.broker import ActionBroker
from aegis.evidence import EvidenceStore, save_artifact
from aegis.findings import FindingService, TransitionError
from aegis.models import RoE
from aegis.proof import ProofError, ProofRunner
from aegis.proof_harnesses import build_harness_contract
from aegis.roe import approve_roe, generate_key
from aegis.sandbox import probe_sandbox
from aegis.store import Store
from aegis.tools import default_registry

REPO_ROOT = Path(__file__).resolve().parent.parent
LAB_ROOT = (REPO_ROOT / "labs" / "vulnerable_app").resolve()
LAB_SECRET = "sk-lab-not-a-real-key-0123456789"
UNSHARE_OK = probe_sandbox().get("backend") == "unshare"


class ProofTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-proof-test-"))
        self.store = Store(self.tmp / "aegis.db")
        self.evidence = EvidenceStore(self.tmp / "evidence")
        self.findings = FindingService(self.store, self.evidence)
        now = datetime.now(timezone.utc)
        roe = RoE(
            engagement_id="eng_proof",
            assets_include=["127.0.0.1", "repo:local/vulnlab"],
            starts_at=now.isoformat(),
            ends_at=(now + timedelta(hours=1)).isoformat(),
            maximum_risk="R3",
            allowed_tools=["proof.lab_demo", "code.scan"],
        )
        self.key = generate_key()
        self.roe = approve_roe(roe, self.key, "user_ops")
        self.asset_roots = {"repo:local/vulnlab": str(LAB_ROOT)}
        self.registry = default_registry()

    def tearDown(self) -> None:
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _artifact(self, payload: bytes, *, action_id: str, tool: str, actor: str) -> str:
        artifact = self.evidence.put(
            payload,
            kind="tool_output",
            media_type="application/json",
            engagement_id="eng_proof",
            actor=actor,
            source={"action_id": action_id, "tool": tool},
        )
        save_artifact(self.store, artifact)
        return artifact.evidence_id

    def _proof_payload(self, finding_ref: str, *, rule_id: str = "AEGIS-XSS-001",
                       asset: str = "repo:local/vulnlab", **overrides) -> bytes:
        payload = {
            "impact_demonstrated": True,
            "cleanup": "sandbox_destroyed",
            "rule_id": rule_id,
            "asset": asset,
            "finding_id": finding_ref,
            "canary": "AEGISPROOF01",
        }
        payload.update(overrides)
        return json.dumps(payload).encode("utf-8")

    def _harness_payload(self, finding_ref: str, *, rule_id: str = "AEGIS-XSS-001",
                         asset: str = "repo:local/vulnlab", harness: str = "xss_canary",
                         proof_level: str | None = None, **overrides) -> bytes:
        if proof_level is None:
            proof_level = "CORROBORATED" if harness == "auth_diff" else "REPRODUCED"
        payload = {
            "impact_demonstrated": False,
            "proof_level": proof_level,
            "impact_result": "no_impact",
            "cleanup": "sandbox_destroyed",
            "rule_id": rule_id,
            "asset": asset,
            "finding_id": finding_ref,
            "canary": "AEGISPROOF01",
        }
        payload.update(overrides)
        contract = build_harness_contract(
            payload,
            harness=harness,
            url="http://127.0.0.1:8080/probe" if harness == "auth_diff" else "http://127.0.0.1:8080/",
            control_url="http://127.0.0.1:8080/control" if harness == "auth_diff" else "",
            finding_id=str(payload.get("finding_id") or ""),
            rule_id=str(payload.get("rule_id") or ""),
            canary=str(payload.get("canary") or ""),
            impact_demonstrated=bool(payload.get("impact_demonstrated")),
            observations=["probe_status=200;control_status=403"] if harness == "auth_diff" else ["canary_tag_reflected_unescaped"],
            requests_made=2 if harness == "auth_diff" else 1,
            control_result={"status_control": 403, "status_probe": 200} if harness == "auth_diff" else "baseline_not_required",
            impact_result=str(payload.get("impact_result") or "no_impact"),
            proof_level=str(payload.get("proof_level") or proof_level),
        )
        return json.dumps(contract).encode("utf-8")

    def _validated_finding(self, rule_id: str = "AEGIS-XSS-001", *, file_name: str = "app.py", line: int = 55) -> str:
        discovery = self._artifact(b'{"discovery": true}', action_id="act_disc", tool="code.scan", actor="agent:code_auditor")
        verification = self._artifact(b'{"verification": true}', action_id="act_verify", tool="code.scan", actor="agent:verifier")
        vulnerability_classes = {
            "AEGIS-XSS-001": "cross_site_scripting",
            "AEGIS-SQL-001": "sql_injection",
            "AEGIS-SECRET-001": "hardcoded_secret",
            "AEGIS-IDOR-001": "access_control",
        }
        finding, created = self.findings.create_finding(
            engagement_id="eng_proof",
            title="test finding",
            severity="high",
            vulnerability_class=vulnerability_classes.get(rule_id, "cross_site_scripting"),
            asset="repo:local/vulnlab",
            description="desc",
            evidence_refs=[discovery],
            created_by="agent:code_auditor",
            location={"file": file_name, "line": line, "rule_id": rule_id, "sink_fingerprint": "sink", "occurrence": 0},
            discovered_run_id="run_discovery",
            discovery_environment_digest="sha256:env",
        )
        self.assertTrue(created)
        self.findings.transition(finding.finding_id, "TRIAGE", actor="agent:verifier")
        self.findings.transition(
            finding.finding_id,
            "VALIDATED",
            actor="agent:verifier",
            run_id="run_discovery",
            proof_level="REPRODUCED",
            verification_evidence_refs=[verification],
            verification_action_id="act_verify",
        )
        return finding.finding_id

    def _broker(self) -> ActionBroker:
        return ActionBroker(
            store=self.store,
            evidence_store=self.evidence,
            roe=self.roe,
            signing_key=self.key,
            registry=self.registry,
            asset_roots=self.asset_roots,
        )

    def _runner(self) -> ProofRunner:
        return ProofRunner(
            self.store,
            self.evidence,
            self.findings,
            self._broker,
            self.roe,
            self.asset_roots,
            registry=self.registry,
            url="http://127.0.0.1:8080/",
        )


class RecordProofTest(ProofTestCase):
    def test_proof_upgrade_requires_independent_proof_actions(self) -> None:
        finding_id = self._validated_finding()
        p1 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_1", tool="proof.lab_demo", actor="agent:prover")
        p2 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_2", tool="proof.lab_demo", actor="agent:proof_verifier")
        updated = self.findings.record_proof(
            finding_id,
            proof_level="IMPACT_DEMONSTRATED",
            actor="agent:proof_verifier",
            run_id="run_proof",
            verification_evidence_refs=[p1, p2],
            verification_action_id="act_proof_2",
            reason="PROOF_DEMONSTRATED",
        )
        self.assertEqual(updated.status, "VALIDATED")
        self.assertEqual(updated.proof_level, "IMPACT_DEMONSTRATED")
        self.assertIn(p1, updated.evidence_refs)
        self.assertIn(p2, updated.verification_evidence_refs)
        entry = updated.history[-1]
        self.assertEqual(entry["event"], "proof_upgraded")
        self.assertEqual(entry["from_status"], "VALIDATED")
        self.assertEqual(entry["to_status"], "VALIDATED")
        self.assertEqual(entry["proof_level"], "IMPACT_DEMONSTRATED")
        self.assertEqual(entry["run_id"], "run_proof")
        events = [e for e in self.store.events(engagement_id="eng_proof") if e["type"] == "finding.proof_upgraded"]
        self.assertEqual(len(events), 1)

    def test_single_action_or_same_action_is_rejected(self) -> None:
        finding_id = self._validated_finding()
        p1 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_1", tool="proof.lab_demo", actor="agent:prover")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1],
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")
        p2 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_1", tool="proof.lab_demo", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx2:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
            )
        self.assertEqual(ctx2.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")

    def test_discovery_action_reuse_is_rejected(self) -> None:
        finding_id = self._validated_finding()
        reused = self._artifact(self._proof_payload(finding_id), action_id="act_disc", tool="proof.lab_demo", actor="agent:prover")
        fresh = self._artifact(self._proof_payload(finding_id), action_id="act_proof_2", tool="proof.lab_demo", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[reused, fresh],
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")

    def test_non_lab_demo_evidence_is_rejected(self) -> None:
        finding_id = self._validated_finding()
        p1 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_1", tool="code.scan", actor="agent:prover")
        p2 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_2", tool="code.scan", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")

    def test_one_proof_plus_verifier_action_is_rejected(self) -> None:
        finding_id = self._validated_finding()
        p1 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_1", tool="proof.lab_demo", actor="agent:prover")
        other = self._artifact(b'{"verification": true}', action_id="act_verify", tool="code.scan", actor="agent:verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1, other],
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")

    def test_negative_impact_or_failed_cleanup_is_rejected(self) -> None:
        finding_id = self._validated_finding()
        for overrides in ({"impact_demonstrated": False}, {"cleanup": "failed"},
                          {"cleanup": "partial"}, {"impact_demonstrated": "true"}):
            p1 = self._artifact(self._proof_payload(finding_id, **overrides), action_id="act_proof_1",
                                tool="proof.lab_demo", actor="agent:prover")
            p2 = self._artifact(self._proof_payload(finding_id, **overrides), action_id="act_proof_2",
                                tool="proof.lab_demo", actor="agent:proof_verifier")
            with self.assertRaises(TransitionError) as ctx:
                self.findings.record_proof(
                    finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                    run_id="run_proof", verification_evidence_refs=[p1, p2],
                )
            self.assertEqual(ctx.exception.code, "PROOF_EVIDENCE_INVALID", overrides)

    def test_mismatched_rule_asset_or_finding_is_rejected(self) -> None:
        finding_id = self._validated_finding()
        for overrides in ({"rule_id": "AEGIS-SQL-001"}, {"asset": "repo:local/other"},
                          {"finding_id": "fnd_other"}, {"finding_id": ""}, {"canary": ""}):
            p1 = self._artifact(self._proof_payload(finding_id, **overrides), action_id="act_proof_1",
                                tool="proof.lab_demo", actor="agent:prover")
            p2 = self._artifact(self._proof_payload(finding_id, **overrides), action_id="act_proof_2",
                                tool="proof.lab_demo", actor="agent:proof_verifier")
            with self.assertRaises(TransitionError) as ctx:
                self.findings.record_proof(
                    finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                    run_id="run_proof", verification_evidence_refs=[p1, p2],
                )
            self.assertEqual(ctx.exception.code, "PROOF_EVIDENCE_INVALID", overrides)

    def test_same_actor_for_both_proofs_is_rejected(self) -> None:
        finding_id = self._validated_finding()
        p1 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_1",
                            tool="proof.lab_demo", actor="agent:prover")
        p2 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_2",
                            tool="proof.lab_demo", actor="agent:prover")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:prover",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")

    def test_recording_actor_must_be_a_proof_actor_and_action_id_proof(self) -> None:
        finding_id = self._validated_finding()
        p1 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_1",
                            tool="proof.lab_demo", actor="agent:prover")
        p2 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_2",
                            tool="proof.lab_demo", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:other_reviewer",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
            )
        self.assertEqual(ctx.exception.code, "SELF_VERIFICATION_FORBIDDEN")
        with self.assertRaises(TransitionError) as ctx2:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
                verification_action_id="act_verify",
            )
        self.assertEqual(ctx2.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")

    def test_state_and_actor_preconditions(self) -> None:
        finding_id = self._validated_finding()
        p1 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_1", tool="proof.lab_demo", actor="agent:prover")
        p2 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_2", tool="proof.lab_demo", actor="agent:proof_verifier")
        base = dict(proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier", run_id="run_proof",
                    verification_evidence_refs=[p1, p2])
        with self.assertRaises(TransitionError) as c1:
            self.findings.record_proof(finding_id, **{**base, "actor": "agent:code_auditor"})
        self.assertEqual(c1.exception.code, "SELF_VERIFICATION_FORBIDDEN")
        with self.assertRaises(TransitionError) as c2:
            self.findings.record_proof(finding_id, **{**base, "proof_level": "REPRODUCED"})
        self.assertEqual(c2.exception.code, "PROOF_LEVEL_INVALID")
        with self.assertRaises(TransitionError) as c3:
            self.findings.record_proof(finding_id, **{**base, "proof_level": "NONSENSE"})
        self.assertEqual(c3.exception.code, "PROOF_LEVEL_INVALID")
        with self.assertRaises(TransitionError) as c4:
            self.findings.record_proof(finding_id, **{**base, "run_id": ""})
        self.assertEqual(c4.exception.code, "VALIDATION_RUN_REQUIRED")
        with self.assertRaises(TransitionError) as c5:
            self.findings.record_proof(finding_id, **{**base, "verification_evidence_refs": []})
        self.assertEqual(c5.exception.code, "VALIDATION_EVIDENCE_REQUIRED")
        with self.assertRaises(TransitionError) as c6:
            self.findings.record_proof(finding_id, **{**base, "actor": "operator_self"})
        self.assertEqual(c6.exception.code, "SELF_VERIFICATION_FORBIDDEN")

    def test_second_upgrade_is_a_downgrade(self) -> None:
        finding_id = self._validated_finding()
        p1 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_1", tool="proof.lab_demo", actor="agent:prover")
        p2 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_2", tool="proof.lab_demo", actor="agent:proof_verifier")
        self.findings.record_proof(
            finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
            run_id="run_proof", verification_evidence_refs=[p1, p2],
        )
        p3 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_3", tool="proof.lab_demo", actor="agent:prover")
        p4 = self._artifact(self._proof_payload(finding_id), action_id="act_proof_4", tool="proof.lab_demo", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof2", verification_evidence_refs=[p3, p4],
            )
        self.assertEqual(ctx.exception.code, "PROOF_LEVEL_DOWNGRADE")

    def test_weak_harness_evidence_cannot_upgrade_to_impact(self) -> None:
        finding_id = self._validated_finding()
        p1 = self._artifact(self._harness_payload(finding_id), action_id="act_harness_1",
                            tool="proof.harness", actor="agent:prover")
        p2 = self._artifact(self._harness_payload(finding_id), action_id="act_harness_2",
                            tool="proof.harness", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
                verification_action_id="act_harness_2", reason="HARNESS_PROOF",
            )
        self.assertEqual(ctx.exception.code, "PROOF_EVIDENCE_INVALID")
        self.assertIn("PROOF_IMPACT_UNSUPPORTED", ctx.exception.message)
        finding = self.findings.get(finding_id)
        self.assertEqual(finding.status, "VALIDATED")
        self.assertEqual(finding.proof_level, "REPRODUCED")
        self.assertNotIn(p1, finding.evidence_refs)
        self.assertNotIn(p2, finding.verification_evidence_refs)

    def test_harness_evidence_single_actor_or_mismatched_rule_is_rejected(self) -> None:
        finding_id = self._validated_finding()
        p1 = self._artifact(self._harness_payload(finding_id), action_id="act_h1",
                            tool="proof.harness", actor="agent:prover")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1],
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")
        p2 = self._artifact(self._harness_payload(finding_id), action_id="act_h2",
                            tool="proof.harness", actor="agent:prover")
        with self.assertRaises(TransitionError) as ctx2:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:prover",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
            )
        self.assertEqual(ctx2.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")
        bad1 = self._artifact(self._harness_payload(finding_id, rule_id="AEGIS-SQL-001", harness="sql_canary"), action_id="act_h3",
                              tool="proof.harness", actor="agent:prover")
        bad2 = self._artifact(self._harness_payload(finding_id, rule_id="AEGIS-SQL-001", harness="sql_canary"), action_id="act_h4",
                              tool="proof.harness", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx3:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[bad1, bad2],
            )
        self.assertEqual(ctx3.exception.code, "PROOF_EVIDENCE_INVALID")

    def test_unvalidated_finding_cannot_be_upgraded(self) -> None:
        discovery = self._artifact(b"{}", action_id="act_disc", tool="code.scan", actor="agent:code_auditor")
        finding, _ = self.findings.create_finding(
            engagement_id="eng_proof", title="draft", severity="low", vulnerability_class="xss",
            asset="repo:local/vulnlab", description="d", evidence_refs=[discovery],
            created_by="agent:code_auditor", location={"file": "app.py", "rule_id": "AEGIS-XSS-001"},
        )
        p1 = self._artifact(self._proof_payload(finding.finding_id), action_id="act_proof_1", tool="proof.lab_demo", actor="agent:prover")
        p2 = self._artifact(self._proof_payload(finding.finding_id), action_id="act_proof_2", tool="proof.lab_demo", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding.finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1, p2],
            )
        self.assertEqual(ctx.exception.code, "ILLEGAL_TRANSITION")


class ProofRunnerTest(ProofTestCase):
    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_pending_until_both_strong_approvals_exist_then_proved(self) -> None:
        finding_id = self._validated_finding()
        runner = self._runner()
        prepared = runner.prepare(finding_id)
        actions = prepared["actions"]
        self.assertEqual([a["role"] for a in actions], ["prover", "verifier"])
        self.assertNotEqual(actions[0]["action_id"], actions[1]["action_id"])
        self.assertNotEqual(actions[0]["action_hash"], actions[1]["action_hash"])

        pending = runner.execute(
            finding_id,
            action_id_prover=actions[0]["action_id"],
            action_id_verifier=actions[1]["action_id"],
        )
        self.assertEqual(pending["status"], "pending_approval")
        self.assertEqual(pending["stage"], "prover")
        self.assertEqual(self.findings.get(finding_id).proof_level, "REPRODUCED")

        broker = self._broker()
        for entry in actions:
            broker.create_approval(entry["action"], approved_by="user_approver", strength="strong")
        result = runner.execute(
            finding_id,
            action_id_prover=actions[0]["action_id"],
            action_id_verifier=actions[1]["action_id"],
        )
        self.assertEqual(result["status"], "proved", result)
        self.assertEqual(result["proof_level"], "IMPACT_DEMONSTRATED")
        self.assertEqual(len(result["evidence_refs"]), 2)
        self.assertEqual(len(set(result["action_ids"])), 2)
        finding = self.findings.get(finding_id)
        self.assertEqual(finding.status, "VALIDATED")
        self.assertEqual(finding.proof_level, "IMPACT_DEMONSTRATED")
        self.assertEqual(finding.history[-1]["event"], "proof_upgraded")
        for evidence_id in result["evidence_refs"]:
            artifact = self.store.get("evidence", evidence_id)
            self.assertTrue(self.evidence.verify(artifact))
            self.assertEqual(artifact["source"]["tool"], "proof.lab_demo")
            text = self.evidence.get_redacted_text(artifact)
            self.assertNotIn(LAB_SECRET, text)
        # Run record for the proof is persisted.
        run = self.store.get("runs", result["run_id"])
        self.assertEqual(run["status"], "COMPLETED")
        self.assertEqual(run["kind"], "proof")

    def test_standard_approvals_do_not_satisfy_r3(self) -> None:
        finding_id = self._validated_finding()
        runner = self._runner()
        prepared = runner.prepare(finding_id)
        broker = self._broker()
        for entry in prepared["actions"]:
            broker.create_approval(entry["action"], approved_by="user_approver", strength="standard")
        result = runner.execute(
            finding_id,
            action_id_prover=prepared["actions"][0]["action_id"],
            action_id_verifier=prepared["actions"][1]["action_id"],
        )
        self.assertEqual(result["status"], "pending_approval")
        self.assertEqual(self.findings.get(finding_id).proof_level, "REPRODUCED")

    def test_prepare_rejects_invalid_inputs(self) -> None:
        draft_evidence = self._artifact(b"{}", action_id="act_disc", tool="code.scan", actor="agent:code_auditor")
        draft, _ = self.findings.create_finding(
            engagement_id="eng_proof", title="draft", severity="low", vulnerability_class="xss",
            asset="repo:local/vulnlab", description="d", evidence_refs=[draft_evidence],
            created_by="agent:code_auditor", location={"file": "app.py", "rule_id": "AEGIS-XSS-001"},
        )
        runner = self._runner()
        with self.assertRaises(ProofError) as ctx:
            runner.prepare(draft.finding_id)
        self.assertEqual(ctx.exception.code, "FINDING_NOT_VALIDATED")

        unsupported = self._validated_finding("AEGIS-CMD-001")
        with self.assertRaises(ProofError) as ctx2:
            self._runner().prepare(unsupported)
        self.assertEqual(ctx2.exception.code, "PROOF_UNAVAILABLE")

    def test_unknown_action_ids_fail_cleanly(self) -> None:
        finding_id = self._validated_finding()
        result = self._runner().execute(finding_id, action_id_prover="act_missing", action_id_verifier="act_missing2")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"], "ACTION_NOT_FOUND")

    def test_reused_or_identical_action_ids_fail(self) -> None:
        finding_id = self._validated_finding()
        result = self._runner().execute(finding_id, action_id_prover="act_same", action_id_verifier="act_same")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"], "PROOF_ACTION_NOT_INDEPENDENT")

    def test_prepared_actions_bind_finding_and_lab_source_hash(self) -> None:
        from aegis.tools_active import LAB_APP_SHA256
        finding_id = self._validated_finding()
        prepared = self._runner().prepare(finding_id)
        self.assertEqual(prepared["source_sha256"], LAB_APP_SHA256)
        for entry in prepared["actions"]:
            params = entry["parameters"]
            self.assertEqual(params["finding_id"], finding_id)
            self.assertEqual(params["source_sha256"], LAB_APP_SHA256)
            self.assertEqual(params["asset"], "repo:local/vulnlab")

    def test_proof_prepared_for_one_finding_cannot_prove_another(self) -> None:
        finding_a = self._validated_finding()
        finding_b = self._validated_finding("AEGIS-SQL-001")
        prepared = self._runner().prepare(finding_a)
        result = self._runner().execute(
            finding_b,
            action_id_prover=prepared["actions"][0]["action_id"],
            action_id_verifier=prepared["actions"][1]["action_id"],
        )
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"], "FINDING_MISMATCH")
        self.assertEqual(self.findings.get(finding_b).proof_level, "REPRODUCED")


if __name__ == "__main__":
    unittest.main()
