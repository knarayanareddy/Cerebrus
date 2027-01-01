"""V3-07 round-2 transition/rollback safety regression tests.

These tests cover single-event goal transitions, full-document rollback on a
total audit failure, and conditional compare-and-swap rollback that preserves a
concurrent writer's newer state.
"""
from __future__ import annotations

import copy
import unittest
from unittest import mock

from aegis.frontier import Frontier, FrontierError
from aegis.planner import GoalStore, PlannerError
from aegis.store import Store


class _GapWriteFailingStore(Store):
    """Store where audit-gap marker writes fail while normal documents work."""

    def put(self, collection, obj_id, data, *, tenant_id="", engagement_id=""):
        if collection == "audit_gaps":
            raise RuntimeError("audit marker storage down")
        return super().put(
            collection, obj_id, data, tenant_id=tenant_id, engagement_id=engagement_id
        )


class GoalTransitionSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")
        self.goals = GoalStore(self.store)
        self.goals.create(
            title="Transition safety", tenant_id="t1", engagement_id="e1",
            goal_id="g1", activate=True,
        )
        self.store.put(
            "facts", "f1",
            {
                "fact_id": "f1", "tenant_id": "t1", "engagement_id": "e1",
                "goal_id": "g1", "evidence_refs": ["ev1"],
            },
            tenant_id="t1", engagement_id="e1",
        )

    def tearDown(self) -> None:
        self.store.close()

    def _events(self, event_type: str | None = None) -> list[dict]:
        return list(self.store.events(type=event_type))

    def test_terminal_transition_emits_exactly_one_terminal_event(self) -> None:
        self.goals.transition("g1", "BLOCKED", tenant_id="t1", engagement_id="e1", reason="wait")
        self.goals.transition(
            "g1", "ACTIVE", tenant_id="t1", engagement_id="e1", reason="resume"
        )
        self.goals.transition(
            "g1", "COMPLETED", tenant_id="t1", engagement_id="e1",
            evidence_refs=["ev1"], reason="done", actor="agent:planner",
        )
        types = [e["type"] for e in self._events() if e["type"].startswith("goal.")]
        self.assertEqual(
            types,
            ["goal.created", "goal.updated", "goal.updated", "goal.completed"],
        )
        completed = self._events("goal.completed")
        self.assertEqual(len(completed), 1)
        payload = completed[0]["payload"]
        self.assertEqual(payload["from"], "ACTIVE")
        self.assertEqual(payload["to"], "COMPLETED")
        self.assertEqual(payload["evidence_refs"], ["ev1"])
        self.assertEqual(payload["actor"], "agent:planner")

    def test_failed_transition_emits_only_goal_failed(self) -> None:
        self.goals.transition(
            "g1", "FAILED", tenant_id="t1", engagement_id="e1", reason="boom"
        )
        types = [e["type"] for e in self._events() if e["type"].startswith("goal.")]
        self.assertEqual(types, ["goal.created", "goal.failed"])
        self.assertEqual(self._events("goal.updated"), [])
        payload = self._events("goal.failed")[0]["payload"]
        self.assertEqual(payload["from"], "ACTIVE")
        self.assertEqual(payload["to"], "FAILED")
        self.assertEqual(payload["reason"], "boom")

    def test_completed_total_audit_failure_restores_entire_goal_document(self) -> None:
        store = _GapWriteFailingStore(":memory:")
        try:
            goals = GoalStore(store)
            goals.create(
                title="Rollback completion", tenant_id="t1", engagement_id="e1",
                goal_id="g1", activate=True,
            )
            store.put(
                "facts", "f1",
                {
                    "fact_id": "f1", "tenant_id": "t1", "engagement_id": "e1",
                    "goal_id": "g1", "evidence_refs": ["ev1"],
                },
                tenant_id="t1", engagement_id="e1",
            )
            before = copy.deepcopy(store.get("goals", "g1"))
            with mock.patch.object(
                store, "append_event", side_effect=RuntimeError("event store down")
            ):
                with self.assertRaises(PlannerError) as ctx:
                    goals.transition(
                        "g1", "COMPLETED", tenant_id="t1", engagement_id="e1",
                        evidence_refs=["ev1"], reason="done",
                    )
            self.assertEqual(ctx.exception.code, "AUDIT_WRITE_FAILED")
            after = store.get("goals", "g1")
            self.assertEqual(after, before)
            self.assertEqual(after["status"], "ACTIVE")
            self.assertEqual(after["evidence_refs"], before["evidence_refs"])
            self.assertEqual(store.events(type="goal.completed"), [])
            self.assertEqual(store.events(type="goal.updated"), [])
            self.assertEqual(store.list("audit_gaps"), [])
        finally:
            store.close()

    def test_goal_rollback_preserves_concurrent_newer_state(self) -> None:
        store = _GapWriteFailingStore(":memory:")
        try:
            goals = GoalStore(store)
            goals.create(
                title="Concurrent goal", tenant_id="t1", engagement_id="e1",
                goal_id="g1", activate=True,
            )
            newer = None

            def append_with_concurrent_update(event):
                nonlocal newer
                current = store.get("goals", "g1")
                newer = dict(current)
                newer["status"] = "BLOCKED"
                newer["status_reason"] = "concurrent writer"
                newer["updated_at"] = "2099-01-01T00:00:00.000Z"
                store.put(
                    "goals", "g1", newer, tenant_id="t1", engagement_id="e1"
                )
                raise RuntimeError("event store down")

            with mock.patch.object(
                store, "append_event", side_effect=append_with_concurrent_update
            ):
                with self.assertRaises(PlannerError) as ctx:
                    goals.transition(
                        "g1", "FAILED", tenant_id="t1", engagement_id="e1",
                        reason="our transition",
                    )
            self.assertEqual(ctx.exception.code, "AUDIT_ROLLBACK_CONFLICT")
            stored = store.get("goals", "g1")
            self.assertEqual(stored, newer)
            self.assertEqual(stored["status"], "BLOCKED")
            self.assertEqual(stored["status_reason"], "concurrent writer")
            self.assertEqual(store.events(type="goal.failed"), [])
            self.assertEqual(store.events(type="goal.updated"), [])
        finally:
            store.close()


class FrontierRollbackSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")
        self.goals = GoalStore(self.store)
        self.goals.create(
            title="Frontier safety", tenant_id="t1", engagement_id="e1", goal_id="g1"
        )
        self.frontier = Frontier(self.store, lease_seconds=60)

    def tearDown(self) -> None:
        self.store.close()

    def test_add_intent_rollback_preserves_concurrent_claim(self) -> None:
        store = _GapWriteFailingStore(":memory:")
        try:
            goals = GoalStore(store)
            goals.create(
                title="Add race", tenant_id="t1", engagement_id="e1", goal_id="g1"
            )
            frontier = Frontier(store, lease_seconds=60)
            claimed = None

            def append_with_claim(event):
                nonlocal claimed
                current = store.get("intents", "i_race")
                claimed = dict(current)
                claimed.update(
                    {
                        "status": "CLAIMED",
                        "lease_owner": "w2",
                        "lease_expires_at": "2099-01-01T00:00:00.000Z",
                        "attempts": 1,
                        "fence_token": 1,
                    }
                )
                store.put(
                    "intents", "i_race", claimed, tenant_id="t1", engagement_id="e1"
                )
                raise RuntimeError("event store down")

            with mock.patch.object(store, "append_event", side_effect=append_with_claim):
                with self.assertRaises(FrontierError) as ctx:
                    frontier.add_intent(
                        goal_id="g1", tenant_id="t1", engagement_id="e1",
                        kind="recon", tool="source.list", intent_id="i_race",
                    )
            self.assertEqual(ctx.exception.code, "AUDIT_ROLLBACK_CONFLICT")
            self.assertEqual(store.get("intents", "i_race"), claimed)
            self.assertEqual(store.get("intents", "i_race")["lease_owner"], "w2")
            self.assertEqual(store.events(type="intent.created"), [])
            self.assertEqual(store.list("audit_gaps"), [])
        finally:
            store.close()

    def test_claim_rollback_preserves_concurrent_heartbeat_state(self) -> None:
        store = _GapWriteFailingStore(":memory:")
        try:
            goals = GoalStore(store)
            goals.create(
                title="Claim race", tenant_id="t1", engagement_id="e1", goal_id="g1"
            )
            frontier = Frontier(store, lease_seconds=60)
            frontier.add_intent(
                goal_id="g1", tenant_id="t1", engagement_id="e1",
                kind="recon", tool="source.list", intent_id="i1",
            )
            newer = None

            def append_with_heartbeat(event):
                nonlocal newer
                current = store.get("intents", "i1")
                newer = dict(current)
                newer["lease_expires_at"] = "2099-01-01T00:00:00.000Z"
                newer["updated_at"] = "2099-01-01T00:00:00.000Z"
                store.put(
                    "intents", "i1", newer, tenant_id="t1", engagement_id="e1"
                )
                raise RuntimeError("event store down")

            with mock.patch.object(
                store, "append_event", side_effect=append_with_heartbeat
            ):
                with self.assertRaises(FrontierError) as ctx:
                    frontier.claim("w1", tenant_id="t1", engagement_id="e1")
            self.assertEqual(ctx.exception.code, "AUDIT_ROLLBACK_CONFLICT")
            stored = store.get("intents", "i1")
            self.assertEqual(stored, newer)
            self.assertEqual(stored["status"], "CLAIMED")
            self.assertEqual(stored["lease_owner"], "w1")
            self.assertEqual(stored["lease_expires_at"], "2099-01-01T00:00:00.000Z")
            self.assertEqual(store.events(type="intent.claimed"), [])
            self.assertEqual(store.list("audit_gaps"), [])
        finally:
            store.close()

    def test_complete_rollback_preserves_concurrent_update(self) -> None:
        store = _GapWriteFailingStore(":memory:")
        try:
            goals = GoalStore(store)
            goals.create(
                title="Complete race", tenant_id="t1", engagement_id="e1", goal_id="g1"
            )
            frontier = Frontier(store, lease_seconds=60)
            frontier.add_intent(
                goal_id="g1", tenant_id="t1", engagement_id="e1",
                kind="recon", tool="source.list", intent_id="i1",
            )
            claimed = frontier.claim("w1", tenant_id="t1", engagement_id="e1")
            newer = None

            def append_with_update(event):
                nonlocal newer
                current = store.get("intents", "i1")
                newer = dict(current)
                newer.pop("result", None)
                newer["status"] = "RUNNING"
                newer["updated_at"] = "2099-01-01T00:00:00.000Z"
                store.put(
                    "intents", "i1", newer, tenant_id="t1", engagement_id="e1"
                )
                raise RuntimeError("event store down")

            with mock.patch.object(
                store, "append_event", side_effect=append_with_update
            ):
                with self.assertRaises(FrontierError) as ctx:
                    frontier.complete(
                        "i1", "w1", claimed["fence_token"], result={"ok": True}
                    )
            self.assertEqual(ctx.exception.code, "AUDIT_ROLLBACK_CONFLICT")
            stored = store.get("intents", "i1")
            self.assertEqual(stored, newer)
            self.assertEqual(stored["status"], "RUNNING")
            self.assertNotIn("result", stored)
            self.assertEqual(store.events(type="intent.completed"), [])
            self.assertEqual(store.list("audit_gaps"), [])
        finally:
            store.close()

    def test_claim_rollback_still_restores_when_no_concurrent_writer(self) -> None:
        store = _GapWriteFailingStore(":memory:")
        try:
            goals = GoalStore(store)
            goals.create(
                title="Claim rollback", tenant_id="t1", engagement_id="e1", goal_id="g1"
            )
            frontier = Frontier(store, lease_seconds=60)
            frontier.add_intent(
                goal_id="g1", tenant_id="t1", engagement_id="e1",
                kind="recon", tool="source.list", intent_id="i1",
            )
            before = copy.deepcopy(store.get("intents", "i1"))
            with mock.patch.object(
                store, "append_event", side_effect=RuntimeError("event store down")
            ):
                with self.assertRaises(FrontierError) as ctx:
                    frontier.claim("w1", tenant_id="t1", engagement_id="e1")
            self.assertEqual(ctx.exception.code, "AUDIT_WRITE_FAILED")
            self.assertEqual(store.get("intents", "i1"), before)
            self.assertEqual(store.list("audit_gaps"), [])
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
