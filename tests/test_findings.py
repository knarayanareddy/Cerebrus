"""Tests for the finding lifecycle, verification, dedup and FIXED rules."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aegis.evidence import EvidenceStore, save_artifact
from aegis.findings import (
    ALLOWED_TRANSITIONS,
    FindingError,
    FindingService,
    TransitionError,
    compute_dedup_key,
)
from aegis.models import FindingStatus
from aegis.store import Store

ENG = "eng_1"
TEN = "t1"
RUN1 = "run_1"
RUN2 = "run_2"
ENV_DIGEST = "sha256:environment-one"


class FindingTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.evidence = EvidenceStore(Path(self.tmp.name) / "evidence")
        self.svc = FindingService(self.store, self.evidence)

    # -- fixture helpers -----------------------------------------------------

    def mk_evidence(
        self,
        *,
        action_id: str = "act_discover",
        engagement: str = ENG,
        tenant: str = TEN,
        content: str = '{"finding": "eval of input"}',
        save: bool = True,
    ):
        artifact = self.evidence.put(
            content,
            kind="tool_output",
            media_type="application/json",
            engagement_id=engagement,
            tenant_id=tenant,
            actor="agent:code_auditor",
            source={"action_id": action_id, "tool": "code.scan"},
        )
        if save:
            save_artifact(self.store, artifact)
        return artifact

    def mk_finding(self, **overrides):
        artifact = overrides.pop("artifact", None) or self.mk_evidence()
        defaults = dict(
            engagement_id=ENG,
            tenant_id=TEN,
            title="eval of user input",
            severity="high",
            vulnerability_class="code_injection",
            asset="repo:local/vulnlab",
            description="eval() called on request data",
            evidence_refs=[artifact.evidence_id],
            created_by="agent:code_auditor",
            location={
                "file": "app.py",
                "line": 10,
                "rule_id": "AEGIS-CMD-001",
                "sink_fingerprint": "eval(q)",
                "occurrence": 0,
            },
            discovered_run_id=RUN1,
            discovery_environment_digest=ENV_DIGEST,
        )
        defaults.update(overrides)
        finding, created = self.svc.create_finding(**defaults)
        return finding, created, artifact

    def to_triage(self, finding_id: str):
        return self.svc.transition(finding_id, "TRIAGE", actor="agent:verifier")

    def to_validated(self, finding_id: str, *, run_id: str = RUN1, action_id: str = "act_verify", content: str = '{"finding": "verified eval"}'):
        self.to_triage(finding_id)
        verification = self.mk_evidence(action_id=action_id, content=content)
        return self.svc.transition(
            finding_id,
            "VALIDATED",
            actor="agent:verifier",
            run_id=run_id,
            proof_level="REPRODUCED",
            verification_evidence_refs=[verification.evidence_id],
            verification_action_id=action_id,
        ), verification

    def to_retest_required(self, finding_id: str):
        validated, _ = self.to_validated(finding_id)
        self.svc.transition(finding_id, "FIX_READY", actor="user:reviewer")
        return self.svc.transition(finding_id, "RETEST_REQUIRED", actor="user:reviewer")

    def add_run(self, run_id: str = RUN2, *, status: str = "COMPLETED", engagement: str = ENG, tenant: str = TEN, digest: str = ENV_DIGEST):
        self.store.put(
            "runs",
            run_id,
            {
                "run_id": run_id,
                "engagement_id": engagement,
                "tenant_id": tenant,
                "status": status,
                "environment_digest": digest,
            },
            tenant_id=tenant,
            engagement_id=engagement,
        )


class CreateFindingTests(FindingTestBase):
    def test_creates_draft_with_observed_proof(self):
        finding, created, artifact = self.mk_finding()
        self.assertTrue(created)
        self.assertEqual(finding.status, "DRAFT")
        self.assertEqual(finding.proof_level, "OBSERVED")
        self.assertEqual(finding.evidence_refs, [artifact.evidence_id])
        self.assertEqual(finding.discovered_run_id, RUN1)
        self.assertEqual(finding.discovery_environment_digest, ENV_DIGEST)
        self.assertTrue(finding.dedup_key.startswith("sha256:"))
        self.assertEqual(finding.history[0]["event"], "created")
        stored = self.svc.get(finding.finding_id)
        self.assertEqual(stored.finding_id, finding.finding_id)
        events = self.store.events(engagement_id=ENG, type="finding.created")
        self.assertEqual(len(events), 1)

    def test_rejects_non_observed_proof_level(self):
        artifact = self.mk_evidence()
        for level in ("REPRODUCED", "CORROBORATED", "IMPACT_DEMONSTRATED", "NOPE"):
            with self.assertRaises(FindingError) as ctx:
                self.svc.create_finding(
                    engagement_id=ENG,
                    tenant_id=TEN,
                    title="t",
                    severity="high",
                    vulnerability_class="code_injection",
                    asset="repo:local/vulnlab",
                    description="d",
                    evidence_refs=[artifact.evidence_id],
                    created_by="agent:code_auditor",
                    proof_level=level,
                )
            self.assertEqual(ctx.exception.code, "INVALID_PROOF_LEVEL")

    def test_rejects_invalid_severity(self):
        with self.assertRaises(FindingError) as ctx:
            self.mk_finding(severity="catastrophic")
        self.assertEqual(ctx.exception.code, "INVALID_SEVERITY")

    def test_rejects_caller_dedup_key(self):
        with self.assertRaises(FindingError) as ctx:
            self.mk_finding(dedup_key="sha256:mine")
        self.assertEqual(ctx.exception.code, "CALLER_DEDUP_KEY_FORBIDDEN")

    def test_rejects_unknown_evidence(self):
        with self.assertRaises(FindingError) as ctx:
            self.mk_finding(evidence_refs=["ev_missing"])
        self.assertEqual(ctx.exception.code, "EVIDENCE_NOT_FOUND")

    def test_rejects_empty_evidence_refs(self):
        with self.assertRaises(FindingError) as ctx:
            self.mk_finding(evidence_refs=[])
        self.assertEqual(ctx.exception.code, "EVIDENCE_NOT_FOUND")

    def test_rejects_foreign_engagement_evidence(self):
        foreign = self.mk_evidence(engagement="eng_2")
        with self.assertRaises(FindingError) as ctx:
            self.mk_finding(evidence_refs=[foreign.evidence_id])
        self.assertEqual(ctx.exception.code, "CROSS_ENGAGEMENT_EVIDENCE")

    def test_rejects_foreign_tenant_evidence(self):
        foreign = self.mk_evidence(tenant="t2")
        with self.assertRaises(FindingError) as ctx:
            self.mk_finding(evidence_refs=[foreign.evidence_id])
        self.assertEqual(ctx.exception.code, "CROSS_TENANT_EVIDENCE")

    def test_rejects_tampered_evidence(self):
        artifact = self.mk_evidence()
        redacted = self.evidence.redacted_path(ENG, artifact.redacted_sha256)
        redacted.write_bytes(b"tampered")
        with self.assertRaises(FindingError) as ctx:
            self.mk_finding(evidence_refs=[artifact.evidence_id])
        self.assertEqual(ctx.exception.code, "EVIDENCE_INVALID")

    def test_list_filters_engagement_and_tenant(self):
        finding, _, _ = self.mk_finding()
        other = self.mk_evidence(engagement="eng_2", tenant=TEN, action_id="act_other")
        self.mk_finding(engagement_id="eng_2", evidence_refs=[other.evidence_id], created_by="agent:code_auditor")
        self.assertEqual([f.finding_id for f in self.svc.list(ENG)], [finding.finding_id])
        self.assertEqual(self.svc.list(ENG, tenant_id="other"), [])
        self.assertEqual(len(self.svc.list("eng_2")), 1)

    def test_get_missing_raises(self):
        with self.assertRaises(FindingError) as ctx:
            self.svc.get("fnd_missing")
        self.assertEqual(ctx.exception.code, "FINDING_NOT_FOUND")


class DedupTests(FindingTestBase):
    def test_key_ignores_line_and_title_but_uses_occurrence(self):
        base = dict(tenant_id=TEN, engagement_id=ENG, asset="repo:local/vulnlab", vulnerability_class="code_injection")
        k1 = compute_dedup_key(**base, location={"file": "a.py", "line": 10, "rule_id": "R1", "sink_fingerprint": "eval(q)", "occurrence": 0})
        k2 = compute_dedup_key(**base, location={"file": "a.py", "line": 99, "rule_id": "R1", "sink_fingerprint": "eval(q)", "occurrence": 0})
        k3 = compute_dedup_key(**base, location={"file": "a.py", "line": 10, "rule_id": "R1", "sink_fingerprint": "eval(q)", "occurrence": 1})
        k4 = compute_dedup_key(**base, location={"file": "b.py", "line": 10, "rule_id": "R1", "sink_fingerprint": "eval(q)", "occurrence": 0})
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)
        self.assertNotEqual(k1, k4)

    def test_rediscovery_with_shifted_line_merges(self):
        finding, created, _ = self.mk_finding()
        second = self.mk_evidence(action_id="act_discover_2", content='{"finding": "eval again"}')
        merged, created_again = self.svc.create_finding(
            engagement_id=ENG,
            tenant_id=TEN,
            title="different title",
            severity="low",
            vulnerability_class="code_injection",
            asset="repo:local/vulnlab",
            description="re-observed",
            evidence_refs=[second.evidence_id],
            created_by="agent:code_auditor",
            location={"file": "app.py", "line": 42, "rule_id": "AEGIS-CMD-001", "sink_fingerprint": "eval(q)", "occurrence": 0},
            discovered_run_id=RUN2,
            discovery_environment_digest=ENV_DIGEST,
        )
        self.assertFalse(created_again)
        self.assertEqual(merged.finding_id, finding.finding_id)
        self.assertEqual(merged.status, "DRAFT")
        self.assertIn(second.evidence_id, merged.evidence_refs)
        self.assertEqual(merged.severity, "high")  # original record kept
        events = [h["event"] for h in merged.history]
        self.assertIn("rediscovered", events)
        self.assertEqual(len(self.store.events(engagement_id=ENG, type="finding.rediscovered")), 1)

    def test_same_rule_two_files_two_findings(self):
        finding, created, _ = self.mk_finding()
        second = self.mk_evidence(action_id="act_discover_2")
        other, created_other, _ = self.mk_finding(
            evidence_refs=[second.evidence_id],
            location={"file": "other.py", "line": 10, "rule_id": "AEGIS-CMD-001", "sink_fingerprint": "eval(q)", "occurrence": 0},
        )
        self.assertTrue(created and created_other)
        self.assertNotEqual(finding.finding_id, other.finding_id)

    def test_dedup_scoped_to_engagement(self):
        finding, _, _ = self.mk_finding()
        foreign_ev = self.mk_evidence(engagement="eng_2")
        other, created_other, _ = self.mk_finding(
            engagement_id="eng_2",
            evidence_refs=[foreign_ev.evidence_id],
            location={"file": "app.py", "line": 10, "rule_id": "AEGIS-CMD-001", "sink_fingerprint": "eval(q)", "occurrence": 0},
        )
        self.assertTrue(created_other)
        self.assertNotEqual(finding.finding_id, other.finding_id)

    def test_rediscovery_of_cannot_confirm_reopens_triage(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        self.svc.transition(finding.finding_id, "CANNOT_CONFIRM", actor="agent:verifier", reason="NOT_REPRODUCED")
        new_ev = self.mk_evidence(action_id="act_discover_2")
        reopened, created, _ = self.mk_finding(evidence_refs=[new_ev.evidence_id], discovered_run_id=RUN2)
        self.assertFalse(created)
        self.assertEqual(reopened.status, "TRIAGE")
        transitions = [h for h in reopened.history if h.get("reason")]
        self.assertEqual(transitions[-1]["reason"], "REDISCOVERED")

    def test_rediscovery_of_fixed_flags_reintroduced(self):
        finding, _, _ = self.mk_finding()
        self.to_retest_required(finding.finding_id)
        self.add_run()
        retest_ev = self.mk_evidence(action_id="act_retest", content='{"finding": "still present"}')
        fixed = self.svc.transition(
            finding.finding_id,
            "FIXED",
            actor="user:reviewer",
            retest_run_id=RUN2,
            retest_evidence_refs=[retest_ev.evidence_id],
            retest_environment_digest=ENV_DIGEST,
        )
        self.assertEqual(fixed.status, "FIXED")
        new_ev = self.mk_evidence(action_id="act_discover_3")
        found, created, _ = self.mk_finding(evidence_refs=[new_ev.evidence_id], discovered_run_id="run_3")
        self.assertFalse(created)
        self.assertEqual(found.status, "RETEST_REQUIRED")
        self.assertEqual(found.history[-1]["reason"], "REINTRODUCED")

    def test_rediscovery_of_false_positive_keeps_status(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        self.svc.transition(finding.finding_id, "FALSE_POSITIVE", actor="user:reviewer", reason="not exploitable")
        new_ev = self.mk_evidence(action_id="act_discover_2")
        found, created, _ = self.mk_finding(evidence_refs=[new_ev.evidence_id], discovered_run_id=RUN2)
        self.assertFalse(created)
        self.assertEqual(found.status, "FALSE_POSITIVE")
        self.assertEqual(found.history[-1]["event"], "rediscovered")


class TransitionMatrixTests(FindingTestBase):
    def test_illegal_edges_rejected(self):
        finding, _, _ = self.mk_finding()
        illegal = [
            ("DRAFT", "VALIDATED"),
            ("DRAFT", "FIXED"),
            ("DRAFT", "RETEST_REQUIRED"),
            ("DRAFT", "CANNOT_CONFIRM"),
        ]
        for from_status, to_status in illegal:
            self.assertNotIn(to_status, ALLOWED_TRANSITIONS[from_status])
            with self.assertRaises(TransitionError) as ctx:
                self.svc.transition(finding.finding_id, to_status, actor="user:reviewer")
            self.assertEqual(ctx.exception.code, "ILLEGAL_TRANSITION")

    def test_unknown_status_and_finding(self):
        finding, _, _ = self.mk_finding()
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(finding.finding_id, "ARCHIVED", actor="user:reviewer")
        self.assertEqual(ctx.exception.code, "ILLEGAL_TRANSITION")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition("fnd_missing", "TRIAGE", actor="user:reviewer")
        self.assertEqual(ctx.exception.code, "FINDING_NOT_FOUND")

    def test_non_validation_edges_allowed(self):
        finding, _, _ = self.mk_finding()
        self.assertEqual(self.to_triage(finding.finding_id).status, "TRIAGE")
        fp = self.svc.transition(finding.finding_id, "FALSE_POSITIVE", actor="user:reviewer", reason="benign")
        self.assertEqual(fp.status, "FALSE_POSITIVE")
        # Terminal state.
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(finding.finding_id, "TRIAGE", actor="user:reviewer")
        self.assertEqual(ctx.exception.code, "ILLEGAL_TRANSITION")

    def test_validation_to_fix_ready_and_cannot_confirm(self):
        f1, _, _ = self.mk_finding()
        validated, _ = self.to_validated(f1.finding_id)
        self.assertEqual(validated.status, "VALIDATED")
        self.assertEqual(self.svc.transition(f1.finding_id, "FIX_READY", actor="user:reviewer").status, "FIX_READY")

        f2, _, _ = self.mk_finding(location={"file": "b.py", "line": 1, "rule_id": "AEGIS-CMD-001", "sink_fingerprint": "eval(r)", "occurrence": 0})
        self.to_validated(f2.finding_id)
        out = self.svc.transition(f2.finding_id, "CANNOT_CONFIRM", actor="agent:verifier", reason="NOT_REPRODUCED")
        self.assertEqual(out.status, "CANNOT_CONFIRM")

    def test_triage_can_be_accepted_risk(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        out = self.svc.transition(finding.finding_id, "ACCEPTED_RISK", actor="user:reviewer", reason="accepted")
        self.assertEqual(out.status, "ACCEPTED_RISK")

    def test_fix_ready_cannot_jump_to_fixed(self):
        finding, _, _ = self.mk_finding()
        self.to_validated(finding.finding_id)
        self.svc.transition(finding.finding_id, "FIX_READY", actor="user:reviewer")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(finding.finding_id, "FIXED", actor="user:reviewer")
        self.assertEqual(ctx.exception.code, "ILLEGAL_TRANSITION")

    def test_retest_required_to_validated_requires_run(self):
        finding, _, _ = self.mk_finding()
        self.to_retest_required(finding.finding_id)
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(finding.finding_id, "VALIDATED", actor="user:reviewer", run_id=RUN2, proof_level="OBSERVED")
        self.assertEqual(ctx.exception.code, "PROOF_LEVEL_DOWNGRADE")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(finding.finding_id, "VALIDATED", actor="user:reviewer")
        self.assertEqual(ctx.exception.code, "VALIDATION_RUN_REQUIRED")
        # Revalidation in a new run requires fresh independent evidence.
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(finding.finding_id, "VALIDATED", actor="user:reviewer", run_id=RUN2)
        self.assertEqual(ctx.exception.code, "VALIDATION_EVIDENCE_REQUIRED")
        revalidation = self.mk_evidence(action_id="act_revalidate", content='{"finding": "revalidated in run 2"}')
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="user:reviewer", run_id=RUN2,
                verification_evidence_refs=[revalidation.evidence_id],
                verification_action_id="act_discover",
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")
        out = self.svc.transition(
            finding.finding_id, "VALIDATED", actor="user:reviewer", run_id=RUN2,
            verification_evidence_refs=[revalidation.evidence_id],
            verification_action_id="act_revalidate",
        )
        self.assertEqual(out.status, "VALIDATED")
        self.assertEqual(out.validated_run_id, RUN2)
        self.assertIn(revalidation.evidence_id, out.verification_evidence_refs)
        self.assertIn(revalidation.evidence_id, out.evidence_refs)


class ValidationTests(FindingTestBase):
    def test_missing_run_id_rejected(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        verification = self.mk_evidence(action_id="act_verify")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="agent:verifier", proof_level="REPRODUCED",
                verification_evidence_refs=[verification.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_RUN_REQUIRED")

    def test_proof_too_weak_rejected(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        verification = self.mk_evidence(action_id="act_verify")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="agent:verifier", run_id=RUN1,
                verification_evidence_refs=[verification.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "PROOF_TOO_WEAK")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="agent:verifier", run_id=RUN1, proof_level="CORROBORATED",
                verification_evidence_refs=[verification.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "PROOF_TOO_WEAK")

    def test_self_verification_forbidden(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        verification = self.mk_evidence(action_id="act_verify")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="agent:code_auditor", run_id=RUN1, proof_level="REPRODUCED",
                verification_evidence_refs=[verification.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "SELF_VERIFICATION_FORBIDDEN")

    def test_missing_verification_evidence_rejected(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        for refs in (None, []):
            with self.assertRaises(TransitionError) as ctx:
                self.svc.transition(
                    finding.finding_id, "VALIDATED", actor="agent:verifier", run_id=RUN1, proof_level="REPRODUCED",
                    verification_evidence_refs=refs,
                )
            self.assertEqual(ctx.exception.code, "VALIDATION_EVIDENCE_REQUIRED")

    def test_discovery_evidence_cannot_verify_itself(self):
        finding, _, discovery = self.mk_finding()
        self.to_triage(finding.finding_id)
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="agent:verifier", run_id=RUN1, proof_level="REPRODUCED",
                verification_evidence_refs=[discovery.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_EVIDENCE_NOT_INDEPENDENT")

    def test_same_action_id_cannot_verify(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        same_action = self.mk_evidence(action_id="act_discover", content='{"finding": "rerun"}')
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="agent:verifier", run_id=RUN1, proof_level="REPRODUCED",
                verification_evidence_refs=[same_action.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")

    def test_verification_action_id_field_checked(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        verification = self.mk_evidence(action_id="act_verify")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="agent:verifier", run_id=RUN1, proof_level="REPRODUCED",
                verification_evidence_refs=[verification.evidence_id], verification_action_id="act_discover",
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")

    def test_foreign_and_tampered_verification_evidence_rejected(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        foreign = self.mk_evidence(action_id="act_verify", engagement="eng_2")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="agent:verifier", run_id=RUN1, proof_level="REPRODUCED",
                verification_evidence_refs=[foreign.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "CROSS_ENGAGEMENT_EVIDENCE")

        foreign_tenant = self.mk_evidence(action_id="act_verify", tenant="t2")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="agent:verifier", run_id=RUN1, proof_level="REPRODUCED",
                verification_evidence_refs=[foreign_tenant.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "CROSS_TENANT_EVIDENCE")

        tampered = self.mk_evidence(action_id="act_verify")
        self.evidence.raw_path(ENG, tampered.sha256).write_bytes(b"corrupted")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="agent:verifier", run_id=RUN1, proof_level="REPRODUCED",
                verification_evidence_refs=[tampered.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "EVIDENCE_INVALID")

    def test_successful_validation_sets_lineage(self):
        finding, _, discovery = self.mk_finding()
        validated, verification = self.to_validated(finding.finding_id, run_id="run_verify")
        self.assertEqual(validated.status, "VALIDATED")
        self.assertEqual(validated.proof_level, "REPRODUCED")
        self.assertEqual(validated.validated_run_id, "run_verify")
        self.assertEqual(validated.validated_by, "agent:verifier")
        self.assertEqual(validated.verification_evidence_refs, [verification.evidence_id])
        self.assertEqual(validated.evidence_refs, [discovery.evidence_id, verification.evidence_id])
        self.assertEqual(validated.history[-1]["from"], "TRIAGE")
        self.assertEqual(validated.history[-1]["to"], "VALIDATED")
        self.assertEqual(validated.history[-1]["run_id"], "run_verify")
        self.assertEqual(len(self.store.events(engagement_id=ENG, type="finding.transitioned")), 2)

    def test_reusing_old_verification_ref_is_rejected(self):
        finding, _, _ = self.mk_finding()
        _, verification = self.to_validated(finding.finding_id)
        # Force back to TRIAGE via CANNOT_CONFIRM -> TRIAGE, then try to validate with the old evidence.
        self.svc.transition(finding.finding_id, "CANNOT_CONFIRM", actor="agent:verifier", reason="x")
        self.svc.transition(finding.finding_id, "TRIAGE", actor="user:reviewer", reason="reopen")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "VALIDATED", actor="agent:verifier", run_id=RUN1, proof_level="REPRODUCED",
                verification_evidence_refs=[verification.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_EVIDENCE_NOT_INDEPENDENT")


class ProofLevelAndSeverityTests(FindingTestBase):
    def test_proof_level_downgrade_rejected(self):
        finding, _, _ = self.mk_finding()
        validated, _ = self.to_validated(finding.finding_id)
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIX_READY", actor="user:reviewer", proof_level="OBSERVED",
            )
        self.assertEqual(ctx.exception.code, "PROOF_LEVEL_DOWNGRADE")
        self.assertEqual(self.svc.get(finding.finding_id).status, "VALIDATED")

    def test_unknown_proof_level_rejected(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(finding.finding_id, "FALSE_POSITIVE", actor="user:reviewer", proof_level="MAYBE")
        self.assertEqual(ctx.exception.code, "INVALID_PROOF_LEVEL")

    def test_agent_cannot_override_severity(self):
        finding, _, _ = self.mk_finding()
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "TRIAGE", actor="agent:verifier", severity_override="low", reason="seems fine",
            )
        self.assertEqual(ctx.exception.code, "SEVERITY_OVERRIDE_FORBIDDEN")

    def test_human_override_requires_reason(self):
        finding, _, _ = self.mk_finding()
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(finding.finding_id, "TRIAGE", actor="user:reviewer", severity_override="low")
        self.assertEqual(ctx.exception.code, "SEVERITY_OVERRIDE_REASON_REQUIRED")

    def test_human_override_keeps_previous_severity_in_history(self):
        finding, _, _ = self.mk_finding()
        out = self.svc.transition(
            finding.finding_id, "TRIAGE", actor="user:reviewer", severity_override="low", reason="not reachable",
        )
        self.assertEqual(out.severity, "low")
        self.assertEqual(out.history[-1]["previous_severity"], "high")
        self.assertEqual(out.history[-1]["severity"], "low")

    def test_operator_actor_may_override(self):
        finding, _, _ = self.mk_finding()
        out = self.svc.transition(
            finding.finding_id, "TRIAGE", actor="operator:oncall", severity_override="critical", reason="escalated",
        )
        self.assertEqual(out.severity, "critical")

    def test_invalid_override_severity(self):
        finding, _, _ = self.mk_finding()
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "TRIAGE", actor="user:reviewer", severity_override="mega", reason="x",
            )
        self.assertEqual(ctx.exception.code, "INVALID_SEVERITY")


class FixedTests(FindingTestBase):
    def _to_retest(self):
        finding, _, _ = self.mk_finding()
        self.to_retest_required(finding.finding_id)
        return finding

    def test_missing_retest_run_id(self):
        finding = self._to_retest()
        evidence = self.mk_evidence(action_id="act_retest")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_evidence_refs=[evidence.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "RETEST_RUN_MISSING")

    def test_unknown_retest_run(self):
        finding = self._to_retest()
        evidence = self.mk_evidence(action_id="act_retest")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[evidence.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "RETEST_RUN_MISSING")

    def test_retest_run_not_completed(self):
        finding = self._to_retest()
        self.add_run(status="RUNNING")
        evidence = self.mk_evidence(action_id="act_retest")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[evidence.evidence_id],
                retest_environment_digest=ENV_DIGEST,
            )
        self.assertEqual(ctx.exception.code, "RETEST_RUN_NOT_COMPLETED")

    def test_retest_run_cannot_be_discovery_run(self):
        finding = self._to_retest()
        self.add_run(run_id=RUN1)
        evidence = self.mk_evidence(action_id="act_retest")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN1, retest_evidence_refs=[evidence.evidence_id],
                retest_environment_digest=ENV_DIGEST,
            )
        self.assertEqual(ctx.exception.code, "RETEST_RUN_SAME_AS_DISCOVERY")

    def test_retest_run_in_other_engagement_rejected(self):
        finding = self._to_retest()
        self.add_run(engagement="eng_2")
        evidence = self.mk_evidence(action_id="act_retest")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[evidence.evidence_id],
                retest_environment_digest=ENV_DIGEST,
            )
        self.assertEqual(ctx.exception.code, "CROSS_ENGAGEMENT_EVIDENCE")

    def test_environment_mismatch_rejected(self):
        finding = self._to_retest()
        self.add_run(digest="sha256:different-environment")
        evidence = self.mk_evidence(action_id="act_retest")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[evidence.evidence_id],
            )
        self.assertEqual(ctx.exception.code, "ENVIRONMENT_MISMATCH")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[evidence.evidence_id],
                retest_environment_digest=ENV_DIGEST,
            )
        self.assertEqual(ctx.exception.code, "ENVIRONMENT_MISMATCH")

    def test_missing_discovery_environment_rejected(self):
        finding, _, _ = self.mk_finding(discovery_environment_digest=None)
        self.to_retest_required(finding.finding_id)
        self.add_run()
        evidence = self.mk_evidence(action_id="act_retest")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[evidence.evidence_id],
                retest_environment_digest=ENV_DIGEST,
            )
        self.assertEqual(ctx.exception.code, "ENVIRONMENT_MISMATCH")

    def test_missing_retest_evidence_rejected(self):
        finding = self._to_retest()
        self.add_run()
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_environment_digest=ENV_DIGEST,
            )
        self.assertEqual(ctx.exception.code, "RETEST_EVIDENCE_REQUIRED")

    def test_stale_evidence_cannot_prove_fixed(self):
        finding, _, discovery = self.mk_finding()
        self.to_retest_required(finding.finding_id)
        self.add_run()
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[discovery.evidence_id],
                retest_environment_digest=ENV_DIGEST,
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_EVIDENCE_NOT_INDEPENDENT")

    def test_valid_retest_fixes_finding(self):
        finding = self._to_retest()
        self.add_run()
        retest = self.mk_evidence(action_id="act_retest", content='{"finding": "not reproduced"}')
        out = self.svc.transition(
            finding.finding_id, "FIXED", actor="user:reviewer",
            retest_run_id=RUN2, retest_evidence_refs=[retest.evidence_id],
            retest_environment_digest=ENV_DIGEST,
        )
        self.assertEqual(out.status, "FIXED")
        self.assertEqual(out.retest_run_id, RUN2)
        self.assertEqual(out.retest_environment_digest, ENV_DIGEST)
        self.assertIn(retest.evidence_id, out.evidence_refs)
        self.assertEqual(out.history[-1]["retest_run_id"], RUN2)
        self.assertEqual(self.svc.get(finding.finding_id).status, "FIXED")

    def test_retest_digest_from_run_record_is_enough(self):
        finding = self._to_retest()
        self.add_run()
        retest = self.mk_evidence(action_id="act_retest")
        out = self.svc.transition(
            finding.finding_id, "FIXED", actor="user:reviewer",
            retest_run_id=RUN2, retest_evidence_refs=[retest.evidence_id],
        )
        self.assertEqual(out.retest_environment_digest, ENV_DIGEST)

    def test_retest_evidence_reusing_discovery_action_rejected(self):
        finding, _, discovery = self.mk_finding()
        self.assertIn("act_discover", str(discovery.source.get("action_id")))
        self.to_retest_required(finding.finding_id)
        self.add_run()
        reused = self.mk_evidence(action_id="act_discover", content='{"finding": "retest via discovery action"}')
        self.assertNotIn(reused.evidence_id, finding.evidence_refs)
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[reused.evidence_id],
                retest_environment_digest=ENV_DIGEST,
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")

    def test_retest_evidence_without_action_id_rejected(self):
        finding = self._to_retest()
        self.add_run()
        retest = self.mk_evidence(action_id="")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[retest.evidence_id],
                retest_environment_digest=ENV_DIGEST,
            )
        self.assertEqual(ctx.exception.code, "VALIDATION_ACTION_NOT_INDEPENDENT")

    def test_rediscovery_history_retains_every_run_id(self):
        finding, _, _ = self.mk_finding()
        self.to_triage(finding.finding_id)
        self.svc.transition(finding.finding_id, "CANNOT_CONFIRM", actor="agent:verifier", reason="NOT_REPRODUCED")
        ev2 = self.mk_evidence(action_id="act_discover_2")
        second, created_2, _ = self.mk_finding(evidence_refs=[ev2.evidence_id], discovered_run_id=RUN2)
        self.assertFalse(created_2)
        self.assertEqual(second.status, "TRIAGE")
        ev3 = self.mk_evidence(action_id="act_discover_3")
        third, created_3, _ = self.mk_finding(evidence_refs=[ev3.evidence_id], discovered_run_id="run_3")
        self.assertFalse(created_3)
        rediscoveries = [h for h in third.history if h.get("event") == "rediscovered"]
        self.assertEqual([h["run_id"] for h in rediscoveries], [RUN2, "run_3"])
        persisted = self.svc.get(finding.finding_id)
        self.assertEqual([h["run_id"] for h in persisted.history if h.get("event") == "rediscovered"], [RUN2, "run_3"])


class RetestWrapperTests(FindingTestBase):
    """The FIXED check must validate the explicit retest comparison record itself."""

    def _wrapper(self, *, comparison=None, digest="sha256:retest-environment", scan_digest="sha256:retest-environment",
                 scan_status="COMPLETED", scan_run_id="run_scan_2", wrapper_id=RUN2, **overrides):
        self.store.put(
            "runs",
            scan_run_id,
            {
                "run_id": scan_run_id,
                "engagement_id": ENG,
                "tenant_id": TEN,
                "status": scan_status,
                "environment_digest": scan_digest,
            },
        )
        base_comparison = {
            "asset_match": True,
            "target_url_match": True,
            "tool_versions_match": True,
            "source_changed": True,
            "discovery_digest": ENV_DIGEST,
            "retest_digest": digest,
            "discovery_source_digest": "sha256:source-old",
            "retest_source_digest": "sha256:source-new",
        }
        if comparison:
            base_comparison.update(comparison)
        doc = {
            "run_id": wrapper_id,
            "engagement_id": ENG,
            "tenant_id": TEN,
            "kind": "retest",
            "status": "COMPLETED",
            "source_run_id": scan_run_id,
            "environment_digest": digest,
            "comparison": base_comparison,
        }
        doc.update(overrides)
        self.store.put("runs", wrapper_id, doc)

    def _setup_finding(self):
        # Each call needs a distinct dedup key so a second call in the same test
        # does not rediscover the already RETEST_REQUIRED finding.
        self._setup_count = getattr(self, "_setup_count", 0) + 1
        finding, _, _ = self.mk_finding(location={
            "file": "app.py",
            "line": 10 + self._setup_count,
            "rule_id": "AEGIS-CMD-001",
            "sink_fingerprint": f"eval(q{self._setup_count})",
            "occurrence": self._setup_count,
        })
        self.to_retest_required(finding.finding_id)
        evidence = self.mk_evidence(action_id=f"act_retest_{self._setup_count}", content='{"finding": "not reproduced"}')
        return finding, evidence

    def test_valid_wrapper_fixes_finding(self):
        finding, evidence = self._setup_finding()
        self._wrapper()
        out = self.svc.transition(
            finding.finding_id, "FIXED", actor="user:reviewer",
            retest_run_id=RUN2, retest_evidence_refs=[evidence.evidence_id],
            retest_environment_digest="sha256:retest-environment",
        )
        self.assertEqual(out.status, "FIXED")
        self.assertEqual(out.retest_environment_digest, "sha256:retest-environment")
        self.assertNotEqual(out.retest_environment_digest, ENV_DIGEST)

    def test_forged_wrapper_without_comparison_is_rejected(self):
        finding, evidence = self._setup_finding()
        self._wrapper(comparison={"asset_match": False})
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[evidence.evidence_id],
                retest_environment_digest="sha256:retest-environment",
            )
        self.assertEqual(ctx.exception.code, "ENVIRONMENT_MISMATCH")

    def test_unchanged_source_or_missing_comparison_is_rejected(self):
        for comparison in ({"source_changed": False},
                           {"discovery_source_digest": "sha256:source-same", "retest_source_digest": "sha256:source-same"},
                           {"discovery_digest": "sha256:other"}):
            finding, evidence = self._setup_finding()
            self._wrapper(comparison=comparison)
            with self.assertRaises(TransitionError) as ctx:
                self.svc.transition(
                    finding.finding_id, "FIXED", actor="user:reviewer",
                    retest_run_id=RUN2, retest_evidence_refs=[evidence.evidence_id],
                    retest_environment_digest="sha256:retest-environment",
                )
            self.assertEqual(ctx.exception.code, "ENVIRONMENT_MISMATCH", comparison)

    def test_missing_source_run_or_bad_digest_is_rejected(self):
        finding, evidence = self._setup_finding()
        self._wrapper(source_run_id="run_missing")
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[evidence.evidence_id],
                retest_environment_digest="sha256:retest-environment",
            )
        self.assertEqual(ctx.exception.code, "RETEST_RUN_MISSING")

        finding2, evidence2 = self._setup_finding()
        self._wrapper(wrapper_id=RUN2, digest="sha256:actual")
        with self.assertRaises(TransitionError) as ctx2:
            self.svc.transition(
                finding2.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[evidence2.evidence_id],
                retest_environment_digest="sha256:different",
            )
        self.assertEqual(ctx2.exception.code, "ENVIRONMENT_MISMATCH")

    def test_wrapper_claiming_discovery_digest_is_rejected(self):
        finding, evidence = self._setup_finding()
        self._wrapper(digest=ENV_DIGEST, comparison={"retest_digest": ENV_DIGEST})
        with self.assertRaises(TransitionError) as ctx:
            self.svc.transition(
                finding.finding_id, "FIXED", actor="user:reviewer",
                retest_run_id=RUN2, retest_evidence_refs=[evidence.evidence_id],
                retest_environment_digest=ENV_DIGEST,
            )
        # Equal source digests are not allowed for a wrapper (source must change).
        self.assertEqual(ctx.exception.code, "ENVIRONMENT_MISMATCH")


if __name__ == "__main__":
    unittest.main()
