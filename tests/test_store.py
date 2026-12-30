import os
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path

from aegis.models import Action, BudgetState, Decision, PolicyDecision, RunEvent
from aegis.store import Store


def make_action(action_id="act_1", **overrides):
    base = dict(
        id=action_id,
        tenant_id="default",
        engagement_id="eng_1",
        objective_id="obj_1",
        intent_id="int_1",
        tool="code.scan",
        parameters={"asset": "repo:local/vulnlab", "path": "app.py"},
        actor="agent:code_auditor",
    )
    base.update(overrides)
    return Action(**base)


def make_decision(action, decision="ALLOW"):
    return PolicyDecision(
        decision=decision,
        reason_codes=["R0_ALLOWED"],
        action_hash="sha256:" + "a" * 64,
        roe_revision=2,
        decided_at="2026-12-28T12:00:00Z",
        detail={"tool_version": "1.0", "target": {"asset": "repo:local/vulnlab"}},
    )


class StoreDocumentTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")

    def tearDown(self):
        self.store.close()

    def test_put_get_delete(self):
        self.store.put("engagements", "eng_1", {"engagement_id": "eng_1", "name": "lab"}, tenant_id="t1", engagement_id="eng_1")
        self.assertEqual(self.store.get("engagements", "eng_1")["name"], "lab")
        self.assertIsNone(self.store.get("engagements", "missing"))
        self.store.put("engagements", "eng_1", {"engagement_id": "eng_1", "name": "lab2"}, tenant_id="t1", engagement_id="eng_1")
        self.assertEqual(self.store.get("engagements", "eng_1")["name"], "lab2")
        self.store.delete("engagements", "eng_1")
        self.assertIsNone(self.store.get("engagements", "eng_1"))

    def test_list_filters_and_order(self):
        for i in range(3):
            self.store.put("findings", f"f{i}", {"i": i}, tenant_id="t1" if i != 2 else "t2", engagement_id="eng_1" if i != 1 else "eng_2")
        self.assertEqual([d["i"] for d in self.store.list("findings")], [0, 1, 2])
        self.assertEqual([d["i"] for d in self.store.list("findings", tenant_id="t1")], [0, 1])
        self.assertEqual([d["i"] for d in self.store.list("findings", engagement_id="eng_1")], [0, 2])
        self.assertEqual([d["i"] for d in self.store.list("findings", tenant_id="t1", engagement_id="eng_1")], [0])
        self.assertEqual([d["i"] for d in self.store.list("findings", predicate=lambda d: d["i"] > 0)], [1, 2])

    def test_atomic_change_read_modify_write(self):
        self.store.put("counters", "c1", {"n": 1}, tenant_id="t1", engagement_id="e1")

        def increment(docs):
            doc = docs[0]
            updated = dict(doc)
            updated["n"] = doc["n"] + 1
            return ("c1", updated, "t1", "e1")

        result = self.store.atomic_change("counters", increment)
        self.assertEqual(result["n"], 2)
        self.assertEqual(self.store.get("counters", "c1")["n"], 2)
        self.assertIsNone(self.store.atomic_change("counters", lambda docs: None))
        with self.assertRaises(RuntimeError):
            self.store.atomic_change("counters", lambda docs: (_ for _ in ()).throw(RuntimeError("boom")))
        # Failed change rolled back and left the stored document unchanged.
        self.assertEqual(self.store.get("counters", "c1")["n"], 2)

    def test_validation(self):
        with self.assertRaises(ValueError):
            self.store.put("", "x", {})
        with self.assertRaises(ValueError):
            self.store.put("c", "", {})
        with self.assertRaises(TypeError):
            self.store.put("c", "x", "not-a-dict")  # type: ignore[arg-type]


class StoreEventTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")

    def tearDown(self):
        self.store.close()

    def test_append_and_filter_events(self):
        self.store.append_event(RunEvent(event_id="evt_1", engagement_id="eng_1", type="run.created"))
        self.store.append_event(RunEvent(event_id="evt_2", engagement_id="eng_1", type="objective.started"))
        self.store.append_event(RunEvent(event_id="evt_3", engagement_id="eng_2", type="run.created"))
        self.assertEqual(len(self.store.events()), 3)
        self.assertEqual([e["event_id"] for e in self.store.events("eng_1")], ["evt_1", "evt_2"])
        self.assertEqual([e["event_id"] for e in self.store.events(type="run.created")], ["evt_1", "evt_3"])
        self.assertEqual([e["event_id"] for e in self.store.events("eng_1", "run.created")], ["evt_1"])

    def test_events_are_append_only_in_database(self):
        self.store.append_event({"event_id": "evt_1", "engagement_id": "eng_1", "type": "run.created"})
        with self.assertRaises(sqlite3.DatabaseError):
            self.store._conn.execute("UPDATE events SET type = 'tampered' WHERE event_id = 'evt_1'")
        with self.assertRaises(sqlite3.DatabaseError):
            self.store._conn.execute("DELETE FROM events WHERE event_id = 'evt_1'")
        self.assertEqual(len(self.store.events()), 1)

    def test_duplicate_event_id_rejected(self):
        self.store.append_event({"event_id": "evt_1", "engagement_id": "eng_1", "type": "run.created"})
        with self.assertRaises(ValueError):
            self.store.append_event({"event_id": "evt_1", "engagement_id": "eng_1", "type": "run.created"})

    def test_event_requires_type(self):
        with self.assertRaises(ValueError):
            self.store.append_event({"engagement_id": "eng_1"})

    def test_generated_event_id_and_time(self):
        self.store.append_event({"engagement_id": "eng_1", "type": "run.created"})
        event = self.store.events()[0]
        self.assertTrue(event["event_id"].startswith("evt_"))
        self.assertTrue(event["occurred_at"])


class StoreDecisionTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")

    def tearDown(self):
        self.store.close()

    def test_record_decision_is_atomic_and_complete(self):
        act = make_action("act_1")
        decision = make_decision(act)
        self.store.record_decision(decision, action=act, trace_id="trace-1")
        stored = self.store.get("decisions", "act_1")
        self.assertEqual(stored["decision"], "ALLOW")
        self.assertEqual(stored["reason_codes"], ["R0_ALLOWED"])
        events = self.store.events("eng_1", "action.decision.recorded")
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["action_id"], "act_1")
        self.assertEqual(event["objective_id"], "obj_1")
        self.assertEqual(event["intent_id"], "int_1")
        self.assertEqual(event["trace_id"], "trace-1")
        self.assertEqual(event["actor"], {"kind": "policy", "id": "gate-v1"})
        payload = event["payload"]
        self.assertEqual(payload["decision"], "ALLOW")
        self.assertEqual(payload["action_hash"], decision.action_hash)
        self.assertEqual(payload["roe_revision"], 2)
        self.assertEqual(payload["policy_version"], "gate-v1")
        self.assertEqual(payload["actor"], "agent:code_auditor")
        self.assertEqual(payload["tool"], "code.scan")
        self.assertEqual(payload["tool_version"], "1.0")
        self.assertEqual(payload["target"], {"asset": "repo:local/vulnlab"})
        self.assertEqual(payload["trace_id"], "trace-1")

    def test_decision_documents_are_append_only(self):
        act = make_action("act_1")
        self.store.record_decision(make_decision(act), action=act)
        with self.assertRaises(ValueError):
            self.store.record_decision(make_decision(act), action=act)
        with self.assertRaises(ValueError):
            self.store.put("decisions", "act_1", {"decision": "ALLOW"})
        with self.assertRaises(ValueError):
            self.store.delete("decisions", "act_1")
        with self.assertRaises(ValueError):
            self.store.put("decisions", "act_2", {"decision": "ALLOW"})
            self.store.put("decisions", "act_2", {"decision": "ALLOW"})
        self.assertEqual(len(self.store.events(type="action.decision.recorded")), 1)

    def test_second_action_gets_second_decision(self):
        a1 = make_action("act_1")
        a2 = make_action("act_2")
        self.store.record_decision(make_decision(a1), action=a1)
        self.store.record_decision(make_decision(a2, "DENY"), action=a2)
        self.assertEqual(self.store.get("decisions", "act_2")["decision"], "DENY")
        self.assertEqual(len(self.store.events()), 2)


class StoreBudgetAndPersistenceTests(unittest.TestCase):
    def test_budget_round_trip(self):
        store = Store(":memory:")
        try:
            self.assertEqual(store.load_budget("eng_1").total_requests, 0)
            budget = BudgetState(
                started_at="2026-12-28T12:00:00Z",
                total_requests=3,
                host_request_times={"127.0.0.1": [1.5, 2.5]},
                tokens_used=42,
                cost_usd=0.25,
            )
            store.save_budget("eng_1", budget)
            loaded = store.load_budget("eng_1")
            self.assertEqual(loaded.to_dict(), budget.to_dict())
            self.assertEqual(store.load_budget("eng_2").total_requests, 0)
        finally:
            store.close()

    def test_file_persistence_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_dir = Path(tmp) / "state"
            db_path = db_dir / "aegis.db"
            store = Store(db_path)
            store.put("engagements", "eng_1", {"engagement_id": "eng_1"}, tenant_id="default", engagement_id="eng_1")
            act = make_action("act_1")
            store.record_decision(make_decision(act), action=act)
            store.save_budget("eng_1", BudgetState(total_requests=1))
            store.close()

            self.assertEqual(stat.S_IMODE(os.stat(db_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(db_path).st_mode), 0o600)
            reopened = Store(db_path)
            try:
                self.assertIsNotNone(reopened.get("engagements", "eng_1"))
                self.assertEqual(reopened.get("decisions", "act_1")["decision"], "ALLOW")
                self.assertEqual(len(reopened.events("eng_1")), 1)
                self.assertEqual(reopened.load_budget("eng_1").total_requests, 1)
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
