"""V3-07 audit-gap, store-capability and cross-process frontier conformance tests."""
from __future__ import annotations

import json
import multiprocessing
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from aegis.frontier import Frontier, FrontierError
from aegis.models import EXIT_INCOMPLETE
from aegis.planner import AutonomousEngine, FactStore, GoalStore, PlannerError
from aegis.runner import run_scan
from aegis.store import Store, audit_status, record_audit_gap
from tests.test_runner import SOURCE_ASSET, SOURCE_ROOT, make_roe
from aegis.crypto import generate_signing_key


class _NoAtomicStore(Store):
    """Store that advertises no transactional compare-and-swap capability."""

    atomic_change = None

    def capabilities(self) -> frozenset[str]:
        return frozenset()


class _GapWriteFailingStore(Store):
    """Store where audit-gap marker writes fail after valid event writes."""

    def put(self, collection, obj_id, data, *, tenant_id="", engagement_id=""):
        if collection == "audit_gaps":
            raise RuntimeError("audit marker storage down")
        return super().put(collection, obj_id, data, tenant_id=tenant_id, engagement_id=engagement_id)


def _mp_claim_one(db: str, queue) -> None:
    store = Store(db)
    try:
        frontier = Frontier(store, lease_seconds=60)
        doc = frontier.claim("mp-worker", tenant_id="t", engagement_id="e")
        queue.put(None if doc is None else (doc["intent_id"], doc["fence_token"], doc["attempts"]))
    finally:
        store.close()


def _mp_claim_short(db: str, worker: str, queue) -> None:
    store = Store(db)
    try:
        frontier = Frontier(store, lease_seconds=0.05)
        doc = frontier.claim(worker, tenant_id="t", engagement_id="e")
        queue.put(None if doc is None else (doc["intent_id"], doc["fence_token"]))
    finally:
        store.close()


class AuditGapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")

    def tearDown(self) -> None:
        self.store.close()

    def _evidence(self, evidence_id: str = "ev_1") -> dict:
        doc = {
            "evidence_id": evidence_id, "tenant_id": "t1", "engagement_id": "e1",
            "kind": "tool_output", "media_type": "application/json", "size_bytes": 1,
            "sha256": "sha256:" + "a" * 64, "redacted_sha256": "sha256:" + "a" * 64,
            "redacted": True, "actor": "agent:x", "created_at": "2026-12-30T00:00:00.000Z",
            "source": {},
        }
        self.store.put("evidence", evidence_id, doc, tenant_id="t1", engagement_id="e1")
        return doc

    def test_goal_event_failure_writes_durable_gap_and_marks_goal(self) -> None:
        goals = GoalStore(self.store)
        with mock.patch.object(self.store, "append_event", side_effect=RuntimeError("event store down")):
            goal = goals.create(
                title="Audit gap goal", tenant_id="t1", engagement_id="e1", run_id="run1",
            )
        self.assertTrue(goal.get("audit_degraded"))
        self.assertEqual(len(goal.get("audit_gap_ids") or []), 1)
        stored = self.store.get("goals", goal["goal_id"])
        self.assertTrue(stored.get("audit_degraded"))
        self.assertEqual(stored.get("audit_gap_ids"), goal["audit_gap_ids"])
        gaps = self.store.list("audit_gaps", tenant_id="t1", engagement_id="e1")
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0]["event_type"], "goal.created")
        self.assertEqual(gaps[0]["source"], "aegis-planner")
        self.assertTrue(gaps[0]["degraded"])
        self.assertIn("RuntimeError", gaps[0]["error"])
        self.assertEqual(self.store.events(type="goal.created"), [])
        status = audit_status(self.store, tenant_id="t1", engagement_id="e1")
        self.assertTrue(status["audit_degraded"])
        self.assertEqual(status["audit_gap_ids"], [gaps[0]["gap_id"]])

    def test_goal_transition_event_failure_marks_goal_degraded(self) -> None:
        goals = GoalStore(self.store)
        goal = goals.create(title="Transition goal", tenant_id="t1", engagement_id="e1", goal_id="g1")
        with mock.patch.object(self.store, "append_event", side_effect=OSError("event disk full")):
            updated = goals.transition("g1", "CANCELLED", tenant_id="t1", engagement_id="e1")
        self.assertTrue(updated.get("audit_degraded"))
        gaps = self.store.list("audit_gaps", tenant_id="t1", engagement_id="e1")
        self.assertEqual([gap["event_type"] for gap in gaps], ["goal.updated"])
        self.assertEqual(self.store.get("goals", "g1")["audit_degraded"], True)

    def test_fact_event_failure_writes_gap_without_losing_fact(self) -> None:
        goals = GoalStore(self.store)
        frontier = Frontier(self.store)
        goals.create(title="Fact goal", tenant_id="t1", engagement_id="e1", goal_id="g1")
        frontier.add_intent(goal_id="g1", tenant_id="t1", engagement_id="e1", kind="recon",
                            tool="source.list", intent_id="i1")
        self._evidence()
        facts = FactStore(self.store)
        with mock.patch.object(self.store, "append_event", side_effect=RuntimeError("event store down")):
            fact = facts.record({
                "fact_id": "fact_1", "tenant_id": "t1", "engagement_id": "e1",
                "goal_id": "g1", "intent_id": "i1", "action_id": "a1",
                "kind": "observation", "statement": "scan ran", "evidence_refs": ["ev_1"],
            })
        stored_fact = self.store.get("facts", "fact_1")
        self.assertIsNotNone(stored_fact)
        self.assertTrue(stored_fact.get("audit_degraded"))
        self.assertEqual(len(stored_fact.get("audit_gap_ids") or []), 1)
        gaps = self.store.list("audit_gaps", tenant_id="t1", engagement_id="e1")
        self.assertEqual([gap["event_type"] for gap in gaps], ["fact.recorded"])
        self.assertEqual(stored_fact["audit_gap_ids"], [gaps[0]["gap_id"]])
        self.assertEqual(self.store.events(type="fact.recorded"), [])

    def test_frontier_event_failure_marks_intent_degraded(self) -> None:
        frontier = Frontier(self.store)
        with mock.patch.object(self.store, "append_event", side_effect=RuntimeError("event store down")):
            intent = frontier.add_intent(
                goal_id="g1", tenant_id="t1", engagement_id="e1", kind="recon",
                tool="source.list", intent_id="i1",
            )
        self.assertTrue(intent.get("audit_degraded"))
        self.assertEqual(len(intent.get("audit_gap_ids") or []), 1)
        stored = frontier.get("i1", tenant_id="t1", engagement_id="e1")
        self.assertTrue(stored.get("audit_degraded"))
        gaps = self.store.list("audit_gaps", tenant_id="t1", engagement_id="e1")
        self.assertEqual(gaps[0]["event_type"], "intent.created")
        self.assertEqual(gaps[0]["source"], "aegis-frontier")
        self.assertEqual(self.store.events(type="intent.created"), [])
        status = frontier.audit_status("t1", "e1")
        self.assertTrue(status["audit_degraded"])
        self.assertEqual(frontier.summary("t1", "e1")["audit_degraded"], True)

    def test_frontier_complete_event_failure_marks_intent_degraded(self) -> None:
        frontier = Frontier(self.store)
        frontier.add_intent(goal_id="g1", tenant_id="t1", engagement_id="e1", kind="recon",
                            tool="source.list", intent_id="i1")
        claimed = frontier.claim("w1", tenant_id="t1", engagement_id="e1")
        with mock.patch.object(self.store, "append_event", side_effect=RuntimeError("event store down")):
            done = frontier.complete("i1", "w1", claimed["fence_token"])
        self.assertEqual(done["status"], "COMPLETED")
        self.assertTrue(done.get("audit_degraded"))
        gaps = self.store.list("audit_gaps", tenant_id="t1", engagement_id="e1")
        self.assertEqual([gap["event_type"] for gap in gaps], ["intent.completed"])
        self.assertEqual(self.store.events(type="intent.completed"), [])

    def test_total_audit_failure_rolls_back_state(self) -> None:
        store = _GapWriteFailingStore(":memory:")
        try:
            goals = GoalStore(store)
            with mock.patch.object(store, "append_event", side_effect=RuntimeError("event store down")):
                with self.assertRaises(PlannerError) as ctx:
                    goals.create(title="Fail closed", tenant_id="t1", engagement_id="e1", goal_id="g_ghost")
            self.assertEqual(ctx.exception.code, "AUDIT_WRITE_FAILED")
            self.assertIsNone(store.get("goals", "g_ghost"))
            self.assertEqual(store.list("goals"), [])
            frontier = Frontier(store)
            with mock.patch.object(store, "append_event", side_effect=RuntimeError("event store down")):
                with self.assertRaises(FrontierError) as fctx:
                    frontier.add_intent(goal_id="g1", tenant_id="t1", engagement_id="e1",
                                        kind="recon", tool="source.list", intent_id="i_ghost")
            self.assertEqual(fctx.exception.code, "AUDIT_WRITE_FAILED")
            self.assertIsNone(store.get("intents", "i_ghost"))
            self.assertEqual(store.list("intents"), [])
            self.assertEqual(store.list("audit_gaps"), [])

            # Existing goal/intent state must survive normal writes, then roll back
            # claim/complete mutations when both event and marker writes fail.
            goal = goals.create(title="Rollback goal", tenant_id="t1", engagement_id="e1", goal_id="g1")
            intent = frontier.add_intent(goal_id="g1", tenant_id="t1", engagement_id="e1",
                                         kind="recon", tool="source.list", intent_id="i1")
            with mock.patch.object(store, "append_event", side_effect=RuntimeError("event store down")):
                with self.assertRaises(FrontierError) as cctx:
                    frontier.claim("w1", tenant_id="t1", engagement_id="e1")
            self.assertEqual(cctx.exception.code, "AUDIT_WRITE_FAILED")
            after_claim = store.get("intents", intent["intent_id"])
            self.assertEqual(after_claim["status"], "PENDING")
            self.assertEqual(after_claim["attempts"], 0)
            self.assertEqual(after_claim["fence_token"], 0)
            self.assertIsNone(after_claim.get("lease_owner"))

            claimed = frontier.claim("w1", tenant_id="t1", engagement_id="e1")
            with mock.patch.object(store, "append_event", side_effect=RuntimeError("event store down")):
                with self.assertRaises(FrontierError) as compctx:
                    frontier.complete(claimed["intent_id"], "w1", claimed["fence_token"], result={"ok": True})
            self.assertEqual(compctx.exception.code, "AUDIT_WRITE_FAILED")
            after_complete = store.get("intents", intent["intent_id"])
            self.assertEqual(after_complete["status"], "CLAIMED")
            self.assertEqual(after_complete["fence_token"], claimed["fence_token"])
            self.assertEqual(after_complete.get("lease_owner"), "w1")
            self.assertNotIn("result", after_complete)
        finally:
            store.close()

    def test_planned_intent_event_failure_marks_goal(self) -> None:
        goals = GoalStore(self.store)
        goal = goals.create(title="Planned goal", tenant_id="t1", engagement_id="e1", goal_id="g_plan")
        engine = AutonomousEngine.__new__(AutonomousEngine)
        engine.store = self.store
        engine.frontier = Frontier(self.store)
        engine.tenant_id = "t1"
        engine.engagement_id = "e1"
        engine.objective_for = None
        with mock.patch.object(self.store, "append_event", side_effect=RuntimeError("event store down")):
            intent_id = engine._add_planned_intent(
                "g_plan", {"kind": "followup", "tool": "code.scan", "intent_id": "i_plan"},
                {"fact_id": "f1", "goal_id": "g_plan"},
            )
        self.assertEqual(intent_id, "i_plan")
        stored_goal = self.store.get("goals", goal["goal_id"])
        self.assertTrue(stored_goal.get("audit_degraded"))
        gaps = self.store.list("audit_gaps", tenant_id="t1", engagement_id="e1")
        self.assertIn("frontier.updated", [gap["event_type"] for gap in gaps])
        frontier_gap = next(gap for gap in gaps if gap["event_type"] == "frontier.updated")
        self.assertIn(frontier_gap["gap_id"], stored_goal.get("audit_gap_ids") or [])

    def test_audit_gaps_are_append_only(self) -> None:
        gap_id = record_audit_gap(
            self.store, tenant_id="t1", engagement_id="e1", source="test",
            event_type="goal.created", payload={"goal_id": "g1"}, actor="test",
            error=RuntimeError("event store down"),
        )
        self.assertIsNotNone(gap_id)
        before = self.store.get("audit_gaps", gap_id)
        with self.assertRaises(ValueError) as ctx:
            self.store.put("audit_gaps", gap_id, {"gap_id": gap_id, "degraded": False},
                           tenant_id="t1", engagement_id="e1")
        self.assertEqual(str(ctx.exception), "AUDIT_GAPS_APPEND_ONLY")
        with self.assertRaises(ValueError) as dctx:
            self.store.delete("audit_gaps", gap_id)
        self.assertEqual(str(dctx.exception), "AUDIT_GAPS_APPEND_ONLY")
        self.assertEqual(self.store.get("audit_gaps", gap_id), before)
        self.assertTrue(audit_status(self.store, tenant_id="t1", engagement_id="e1")["audit_degraded"])
        with self.assertRaises(Exception):
            with self.store._lock:
                self.store._conn.execute(
                    "UPDATE documents SET json = '{}' WHERE collection = 'audit_gaps' AND obj_id = ?",
                    (gap_id,),
                )
        self.assertEqual(self.store.get("audit_gaps", gap_id), before)

    def test_runner_manifest_surfaces_audit_degradation(self) -> None:
        key = generate_signing_key()
        roe = make_roe(key, engagement_id="eng_audit_gap", include=[SOURCE_ASSET])
        store = Store(":memory:")
        try:
            gap_id = record_audit_gap(
                store,
                tenant_id="default", engagement_id="eng_audit_gap", source="test",
                event_type="goal.created", payload={"goal_id": "g1"}, actor="test",
                error=RuntimeError("event store down"),
            )
            self.assertIsNotNone(gap_id)
            with tempfile.TemporaryDirectory() as out:
                result = run_scan(
                    roe=roe, signing_key=key, out_dir=out,
                    source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                    fail_on="critical", store=store, engine="autonomous",
                    engagement_name="audit-gap",
                )
                manifest = result.manifest or {}
                self.assertTrue(manifest.get("audit_degraded"))
                self.assertIn(gap_id, manifest.get("audit_gap_ids") or [])
                self.assertTrue(any("audit degraded" in reason for reason in manifest.get("incomplete_reasons") or []))
                self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
        finally:
            store.close()

    def _assert_incomplete_artifacts(self, out: str, result, store: Store, *, expect_gap: str | None) -> tuple[dict, dict, dict]:
        manifest = json.loads((Path(out) / "run-manifest.json").read_text(encoding="utf-8"))
        findings_doc = json.loads((Path(out) / "findings.json").read_text(encoding="utf-8"))
        sarif = json.loads((Path(out) / "findings.sarif").read_text(encoding="utf-8"))
        invocation = sarif["runs"][0]["invocations"][0]
        self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
        self.assertEqual(manifest["exit_code"], EXIT_INCOMPLETE)
        self.assertEqual(findings_doc["exit_code"], EXIT_INCOMPLETE)
        self.assertTrue(findings_doc["incomplete"])
        self.assertFalse(invocation["executionSuccessful"])
        self.assertEqual(invocation["exitCode"], EXIT_INCOMPLETE)
        self.assertTrue(manifest["audit_degraded"])
        self.assertIn("audit", " ".join(manifest.get("incomplete_reasons") or []).lower())
        run_doc = store.get("runs", result.run_id)
        self.assertEqual(run_doc["exit_code"], EXIT_INCOMPLETE)
        gaps = store.list("audit_gaps", tenant_id="default", engagement_id=result.engagement_id)
        if expect_gap is not None:
            self.assertIn(expect_gap, [gap.get("event_type") for gap in gaps])
        return manifest, findings_doc, sarif

    def test_runner_late_audit_status_failure_forces_incomplete_outputs(self) -> None:
        key = generate_signing_key()
        roe = make_roe(key, engagement_id="eng_audit_late", include=[SOURCE_ASSET])
        store = Store(":memory:")
        try:
            clean = {"audit_degraded": False, "audit_gap_ids": [], "audit_gaps": []}
            with tempfile.TemporaryDirectory() as out:
                with mock.patch(
                    "aegis.runner.audit_status",
                    side_effect=[clean, RuntimeError("audit store down")],
                ):
                    result = run_scan(
                        roe=roe, signing_key=key, out_dir=out,
                        source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                        fail_on="critical", store=store, engagement_name="audit-late",
                    )
                manifest, _findings, _sarif = self._assert_incomplete_artifacts(
                    out, result, store, expect_gap=None
                )
                self.assertIn("audit status unavailable", manifest["audit_status_error"])
        finally:
            store.close()

    def test_runner_finalize_event_failure_is_incomplete_and_records_gap(self) -> None:
        key = generate_signing_key()
        roe = make_roe(key, engagement_id="eng_audit_finalize", include=[SOURCE_ASSET])
        store = Store(":memory:")
        original_append = store.append_event

        def fail_completed(event):
            data = event.to_dict() if hasattr(event, "to_dict") else dict(event)
            if data.get("type") == "run.completed":
                raise RuntimeError("event store down at finalize")
            return original_append(event)

        try:
            with tempfile.TemporaryDirectory() as out:
                with mock.patch.object(store, "append_event", side_effect=fail_completed):
                    result = run_scan(
                        roe=roe, signing_key=key, out_dir=out,
                        source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                        fail_on="critical", store=store, engagement_name="audit-finalize",
                    )
                self._assert_incomplete_artifacts(out, result, store, expect_gap="run.completed")
                self.assertNotIn("run.completed", [e.get("type") for e in store.events()])
        finally:
            store.close()

    def test_runner_finalize_double_audit_failure_rewrites_failed_artifacts(self) -> None:
        key = generate_signing_key()
        roe = make_roe(key, engagement_id="eng_audit_double", include=[SOURCE_ASSET])
        store = _GapWriteFailingStore(":memory:")
        original_append = store.append_event

        def fail_completed(event):
            data = event.to_dict() if hasattr(event, "to_dict") else dict(event)
            if data.get("type") == "run.completed":
                raise RuntimeError("event store down at finalize")
            return original_append(event)

        try:
            with tempfile.TemporaryDirectory() as out:
                with mock.patch.object(store, "append_event", side_effect=fail_completed):
                    result = run_scan(
                        roe=roe, signing_key=key, out_dir=out,
                        source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                        fail_on="critical", store=store, engagement_name="audit-double",
                    )
                manifest, _findings, _sarif = self._assert_incomplete_artifacts(
                    out, result, store, expect_gap=None
                )
                self.assertEqual(result.status, "FAILED")
                self.assertEqual(manifest["status"], "FAILED")
                self.assertEqual(store.list("audit_gaps"), [])
        finally:
            store.close()

    def test_denied_event_gap_marks_manifest_incomplete(self) -> None:
        key = generate_signing_key()
        roe = make_roe(key, engagement_id="eng_denied_gap", include=[SOURCE_ASSET])
        store = Store(":memory:")
        original_append = store.append_event

        def fail_denied(event):
            data = event.to_dict() if hasattr(event, "to_dict") else dict(event)
            if data.get("type") == "run.failed":
                raise RuntimeError("event store down on deny")
            return original_append(event)

        try:
            with tempfile.TemporaryDirectory() as out:
                with mock.patch.object(store, "append_event", side_effect=fail_denied):
                    result = run_scan(
                        roe=roe, signing_key=None, out_dir=out,
                        source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                        fail_on="critical", store=store, engagement_name="denied-gap",
                    )
                manifest = json.loads((Path(out) / "run-manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(result.status, "DENIED")
                self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
                self.assertEqual(manifest["status"], "DENIED")
                self.assertEqual(manifest["exit_code"], EXIT_INCOMPLETE)
                self.assertTrue(manifest["audit_degraded"])
                self.assertEqual(len(manifest["audit_gap_ids"]), 1)
                self.assertEqual(len(manifest["audit_gaps"]), 1)
                self.assertTrue(any("audit degraded" in r for r in manifest["incomplete_reasons"]))
                self.assertEqual(store.get("runs", result.run_id)["exit_code"], EXIT_INCOMPLETE)
                gaps = store.list("audit_gaps", tenant_id="default", engagement_id=roe.engagement_id)
                self.assertEqual([gap["event_type"] for gap in gaps], ["run.failed"])
                self.assertEqual(manifest["audit_gap_ids"], [gaps[0]["gap_id"]])
        finally:
            store.close()

    def test_denied_preexisting_gap_forces_incomplete(self) -> None:
        key = generate_signing_key()
        roe = make_roe(key, engagement_id="eng_denied_preexisting", include=[SOURCE_ASSET])
        store = Store(":memory:")
        try:
            gap_id = record_audit_gap(
                store, tenant_id="default", engagement_id=roe.engagement_id, source="test",
                event_type="goal.created", payload={"goal_id": "g1"}, actor="test",
                error=RuntimeError("event store down"),
            )
            with tempfile.TemporaryDirectory() as out:
                result = run_scan(
                    roe=roe, signing_key=None, out_dir=out,
                    source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                    fail_on="critical", store=store, engagement_name="denied-preexisting",
                )
                manifest = json.loads((Path(out) / "run-manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
                self.assertEqual(manifest["exit_code"], EXIT_INCOMPLETE)
                self.assertTrue(manifest["audit_degraded"])
                self.assertIn(gap_id, manifest["audit_gap_ids"])
        finally:
            store.close()

    def test_denied_double_audit_failure_is_incomplete_and_reported(self) -> None:
        key = generate_signing_key()
        roe = make_roe(key, engagement_id="eng_denied_double", include=[SOURCE_ASSET])
        store = _GapWriteFailingStore(":memory:")
        original_append = store.append_event

        def fail_denied(event):
            data = event.to_dict() if hasattr(event, "to_dict") else dict(event)
            if data.get("type") == "run.failed":
                raise RuntimeError("event store down on deny")
            return original_append(event)

        try:
            with tempfile.TemporaryDirectory() as out:
                with mock.patch.object(store, "append_event", side_effect=fail_denied):
                    result = run_scan(
                        roe=roe, signing_key=None, out_dir=out,
                        source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                        fail_on="critical", store=store, engagement_name="denied-double",
                    )
                manifest = json.loads((Path(out) / "run-manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(result.status, "DENIED")
                self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
                self.assertEqual(manifest["exit_code"], EXIT_INCOMPLETE)
                self.assertTrue(manifest["audit_degraded"])
                self.assertIn("audit status unavailable", manifest["audit_status_error"])
                self.assertEqual(manifest["audit_gaps"], [])
                self.assertEqual(store.list("audit_gaps"), [])
        finally:
            store.close()

    def test_runner_report_objective_event_gap_forces_incomplete_outputs(self) -> None:
        key = generate_signing_key()
        roe = make_roe(key, engagement_id="eng_report_gap", include=[SOURCE_ASSET])
        store = Store(":memory:")
        original_append = store.append_event

        def fail_report_objective(event):
            data = event.to_dict() if hasattr(event, "to_dict") else dict(event)
            payload = data.get("payload") or {}
            if data.get("type") in ("objective.started", "objective.completed") and payload.get("role") == "report":
                raise RuntimeError("event store down on report objective")
            return original_append(event)

        try:
            with tempfile.TemporaryDirectory() as out:
                with mock.patch.object(store, "append_event", side_effect=fail_report_objective):
                    result = run_scan(
                        roe=roe, signing_key=key, out_dir=out,
                        source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                        fail_on="critical", store=store, engagement_name="report-gap",
                    )
                self._assert_incomplete_artifacts(out, result, store, expect_gap="objective.completed")
                report_md = (Path(out) / "report.md").read_text(encoding="utf-8")
                self.assertIn("incomplete", report_md.lower())
        finally:
            store.close()

    def test_runner_report_objective_double_audit_failure_rewrites_failed(self) -> None:
        key = generate_signing_key()
        roe = make_roe(key, engagement_id="eng_report_double", include=[SOURCE_ASSET])
        store = _GapWriteFailingStore(":memory:")
        original_append = store.append_event

        def fail_report_objective(event):
            data = event.to_dict() if hasattr(event, "to_dict") else dict(event)
            payload = data.get("payload") or {}
            if data.get("type") in ("objective.started", "objective.completed") and payload.get("role") == "report":
                raise RuntimeError("event store down on report objective")
            return original_append(event)

        try:
            with tempfile.TemporaryDirectory() as out:
                with mock.patch.object(store, "append_event", side_effect=fail_report_objective):
                    result = run_scan(
                        roe=roe, signing_key=key, out_dir=out,
                        source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                        fail_on="critical", store=store, engagement_name="report-double",
                    )
                manifest, _findings, _sarif = self._assert_incomplete_artifacts(
                    out, result, store, expect_gap=None
                )
                self.assertEqual(result.status, "FAILED")
                self.assertEqual(manifest["status"], "FAILED")
                self.assertIn("audit status unavailable", manifest["audit_status_error"])
                self.assertEqual(store.list("audit_gaps"), [])
        finally:
            store.close()


class StoreCapabilityAndConcurrencyTests(unittest.TestCase):
    def test_store_advertises_atomic_change(self) -> None:
        store = Store(":memory:")
        try:
            self.assertIn("atomic_change", store.capabilities())
        finally:
            store.close()

    def test_frontier_requires_atomic_change_unless_explicit_single_process(self) -> None:
        store = _NoAtomicStore(":memory:")
        try:
            with self.assertRaises(FrontierError) as ctx:
                Frontier(store)
            self.assertEqual(ctx.exception.code, "STORE_ATOMIC_CHANGE_REQUIRED")
            local = Frontier(store, allow_process_local=True)
            doc = local.add_intent(goal_id="g1", tenant_id="t1", engagement_id="e1",
                                   kind="recon", tool="source.list")
            claimed = local.claim("w1", tenant_id="t1", engagement_id="e1")
            self.assertEqual(claimed["intent_id"], doc["intent_id"])
        finally:
            store.close()

    def test_two_processes_claim_one_intent_exactly_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "claims.db")
            store = Store(db)
            try:
                frontier = Frontier(store, lease_seconds=60)
                doc = frontier.add_intent(goal_id="g", tenant_id="t", engagement_id="e",
                                          kind="scan", tool="code.scan", intent_id="int_one")
            finally:
                store.close()
            ctx = multiprocessing.get_context("spawn")
            queue = ctx.Queue()
            procs = [ctx.Process(target=_mp_claim_one, args=(db, queue)) for _ in range(4)]
            for proc in procs:
                proc.start()
            for proc in procs:
                proc.join(40)
            self.assertTrue(all(proc.exitcode == 0 for proc in procs))
            results = [queue.get(timeout=5) for _ in procs]
            claimed = [item for item in results if item is not None]
            self.assertEqual(len(claimed), 1)
            self.assertEqual(claimed[0], (doc["intent_id"], 1, 1))
            verify = Store(db)
            try:
                persisted = verify.get("intents", doc["intent_id"])
                self.assertEqual(persisted["attempts"], 1)
                self.assertEqual(persisted["fence_token"], 1)
            finally:
                verify.close()

    def test_two_process_stale_owner_cannot_complete_after_lease_loss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "stale.db")
            store = Store(db)
            try:
                frontier = Frontier(store, lease_seconds=60)
                doc = frontier.add_intent(goal_id="g", tenant_id="t", engagement_id="e",
                                          kind="scan", tool="code.scan", intent_id="int_stale")
            finally:
                store.close()
            ctx = multiprocessing.get_context("spawn")
            queue = ctx.Queue()
            proc = ctx.Process(target=_mp_claim_short, args=(db, "mp-w1", queue))
            proc.start()
            proc.join(20)
            self.assertEqual(proc.exitcode, 0)
            first = queue.get(timeout=5)
            self.assertEqual(first, (doc["intent_id"], 1))
            # Wait for the short lease to expire, then reclaim from this process.
            time.sleep(0.2)
            store = Store(db)
            try:
                frontier = Frontier(store, lease_seconds=60)
                reclaimed = frontier.claim("mp-w2", tenant_id="t", engagement_id="e")
                self.assertIsNotNone(reclaimed)
                self.assertEqual(reclaimed["intent_id"], doc["intent_id"])
                self.assertEqual(reclaimed["fence_token"], 2)
                with self.assertRaises(FrontierError) as ctx_err:
                    frontier.complete(doc["intent_id"], "mp-w1", first[1])
                self.assertEqual(ctx_err.exception.code, "STALE_FENCE")
                persisted = frontier.get(doc["intent_id"], tenant_id="t", engagement_id="e")
                self.assertEqual(persisted["fence_token"], 2)
                self.assertEqual(persisted["lease_owner"], "mp-w2")
                self.assertEqual(persisted["status"], "CLAIMED")
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
