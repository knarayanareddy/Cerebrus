"""V2-07 durable goal/fact/evidence-lineage tests."""
from __future__ import annotations

import os
import tempfile
import unittest

from aegis.evidence import EvidenceStore, save_artifact
from aegis.frontier import Frontier
from aegis.planner import FactStore, GoalStore, PlannerError
from aegis.store import Store


class _FakeEvidenceVerifier:
    def __init__(self, ok: bool = True) -> None:
        self.ok = ok
        self.seen: list[str] = []

    def verify(self, artifact) -> bool:
        self.seen.append(artifact.evidence_id)
        return self.ok


class GoalStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")
        self.goals = GoalStore(self.store)
        self.frontier = Frontier(self.store)
        self.clock = [1_700_000_000.0]

    def tearDown(self) -> None:
        self.store.close()

    def _goal(self, **kw) -> dict:
        return self.goals.create(
            title=kw.pop("title", "Assess lab"),
            tenant_id=kw.pop("tenant_id", "t1"),
            engagement_id=kw.pop("engagement_id", "e1"),
            run_id=kw.pop("run_id", "run1"),
            **kw,
        )

    def test_legal_transitions_and_terminal_states(self) -> None:
        goal = self._goal()
        self.assertEqual(goal["status"], "PENDING")
        active = self.goals.transition(goal["goal_id"], "ACTIVE", tenant_id="t1", engagement_id="e1")
        self.assertEqual(active["status"], "ACTIVE")
        blocked = self.goals.transition(goal["goal_id"], "BLOCKED", tenant_id="t1", engagement_id="e1", reason="wait")
        self.assertEqual(blocked["status"], "BLOCKED")
        self.goals.transition(goal["goal_id"], "ACTIVE", tenant_id="t1", engagement_id="e1")
        cancelled = self.goals.transition(goal["goal_id"], "CANCELLED", tenant_id="t1", engagement_id="e1")
        self.assertEqual(cancelled["status"], "CANCELLED")
        with self.assertRaises(PlannerError) as ctx:
            self.goals.transition(goal["goal_id"], "ACTIVE", tenant_id="t1", engagement_id="e1")
        self.assertEqual(ctx.exception.code, "ILLEGAL_GOAL_TRANSITION")
        with self.assertRaises(PlannerError) as ctx:
            self.goals.transition(goal["goal_id"], "COMPLETED", tenant_id="t1", engagement_id="e1")
        self.assertEqual(ctx.exception.code, "ILLEGAL_GOAL_TRANSITION")
        # PENDING -> COMPLETED is illegal even with evidence.
        other = self._goal(title="Other")
        with self.assertRaises(PlannerError) as ctx:
            self.goals.transition(other["goal_id"], "COMPLETED", tenant_id="t1", engagement_id="e1")
        self.assertEqual(ctx.exception.code, "ILLEGAL_GOAL_TRANSITION")

    def test_completion_requires_linked_fact_evidence(self) -> None:
        goal = self._goal()
        self.goals.transition(goal["goal_id"], "ACTIVE", tenant_id="t1", engagement_id="e1")
        with self.assertRaises(PlannerError) as ctx:
            self.goals.transition(goal["goal_id"], "COMPLETED", tenant_id="t1", engagement_id="e1")
        self.assertEqual(ctx.exception.code, "GOAL_EVIDENCE_REQUIRED")
        with self.assertRaises(PlannerError) as ctx:
            self.goals.transition(goal["goal_id"], "COMPLETED", tenant_id="t1", engagement_id="e1",
                                  evidence_refs=["ev_fake"])
        self.assertEqual(ctx.exception.code, "GOAL_EVIDENCE_REQUIRED")
        # Record evidence + fact in scope, then complete.
        ev = self._evidence("ev_goal_1")
        self.frontier.add_intent(
            goal_id=goal["goal_id"], tenant_id="t1", engagement_id="e1",
            kind="recon", tool="source.list", intent_id="int_1",
        )
        self._fact(goal["goal_id"], "int_1", "act_1", [ev["evidence_id"]])
        done = self.goals.transition(goal["goal_id"], "COMPLETED", tenant_id="t1",
                                     engagement_id="e1", evidence_refs=["ev_goal_1"])
        self.assertEqual(done["status"], "COMPLETED")
        self.assertEqual(done["evidence_refs"], ["ev_goal_1"])
        with self.assertRaises(PlannerError) as ctx:
            self.goals.transition(goal["goal_id"], "ACTIVE", tenant_id="t1", engagement_id="e1")
        self.assertEqual(ctx.exception.code, "ILLEGAL_GOAL_TRANSITION")

    def test_tenant_and_engagement_filters(self) -> None:
        g1 = self._goal(tenant_id="t1", engagement_id="e1")
        self._goal(tenant_id="t2", engagement_id="e1")
        self._goal(tenant_id="t1", engagement_id="e2")
        self.assertIsNone(self.goals.get(g1["goal_id"], tenant_id="t2"))
        self.assertIsNone(self.goals.get(g1["goal_id"], tenant_id="t1", engagement_id="e2"))
        listed = self.goals.list(tenant_id="t1", engagement_id="e1")
        self.assertEqual([g["goal_id"] for g in listed], [g1["goal_id"]])
        with self.assertRaises(PlannerError) as ctx:
            self.goals.transition(g1["goal_id"], "CANCELLED", tenant_id="t2", engagement_id="e1")
        self.assertEqual(ctx.exception.code, "GOAL_NOT_FOUND")

    def _evidence(self, evidence_id: str) -> dict:
        doc = {
            "evidence_id": evidence_id, "tenant_id": "t1", "engagement_id": "e1",
            "kind": "tool_output", "media_type": "application/json", "size_bytes": 1,
            "sha256": "sha256:" + "a" * 64, "redacted_sha256": "sha256:" + "a" * 64,
            "redacted": True, "actor": "agent:x", "created_at": "2026-12-30T00:00:00.000Z",
            "source": {},
        }
        self.store.put("evidence", evidence_id, doc, tenant_id="t1", engagement_id="e1")
        return doc

    def _fact(self, goal_id: str, intent_id: str, action_id: str, refs: list[str], **kw) -> dict:
        return FactStore(self.store).record({
            "tenant_id": kw.get("tenant_id", "t1"),
            "engagement_id": kw.get("engagement_id", "e1"),
            "goal_id": goal_id, "intent_id": intent_id, "action_id": action_id,
            "kind": kw.get("kind", "observation"), "statement": kw.get("statement", "tool ran"),
            "evidence_refs": refs,
        })


class FactStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.tmp.name, "facts.db"))
        self.evidence = EvidenceStore(os.path.join(self.tmp.name, "evidence"))
        self.facts = FactStore(self.store, evidence_store=self.evidence)
        self.goals = GoalStore(self.store)
        self.frontier = Frontier(self.store)
        self.goals.create(title="Facts goal", tenant_id="t1", engagement_id="e1", run_id="run1", goal_id="g1")
        self.frontier.add_intent(goal_id="g1", tenant_id="t1", engagement_id="e1",
                                 kind="recon", tool="source.list", intent_id="i1")
        self.goals.create(title="Facts goal t2", tenant_id="t2", engagement_id="e1", run_id="run1", goal_id="g2")
        self.frontier.add_intent(goal_id="g2", tenant_id="t2", engagement_id="e1",
                                 kind="recon", tool="source.list", intent_id="i2")
        self.artifact = self._real_evidence("ev_1", tenant_id="t1", engagement_id="e1")

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _real_evidence(self, *args, tenant_id="t1", engagement_id="e1"):
        # positional compatibility helper
        if args:
            data = f"payload-{args[0]}".encode()
        else:
            data = b"payload"
        artifact = self.evidence.put(
            data, kind="tool_output", media_type="application/json",
            engagement_id=engagement_id, tenant_id=tenant_id, actor="agent:test", redact=True,
        )
        save_artifact(self.store, artifact)
        return artifact

    def test_fact_requires_action_intent_and_existing_evidence(self) -> None:
        base = {
            "tenant_id": "t1", "engagement_id": "e1", "goal_id": "g1",
            "intent_id": "i1", "action_id": "a1", "kind": "observation",
            "statement": "scan ran", "evidence_refs": [self.artifact.evidence_id],
        }
        for field, code in (("action_id", "ACTION_REQUIRED"), ("intent_id", "INTENT_REQUIRED"),
                            ("tenant_id", "TENANT_REQUIRED")):
            bad = dict(base)
            bad[field] = ""
            with self.assertRaises(PlannerError) as ctx:
                self.facts.record(bad)
            self.assertEqual(ctx.exception.code, code)
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record({**base, "evidence_refs": []})
        self.assertEqual(ctx.exception.code, "FACT_EVIDENCE_REQUIRED")
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record({**base, "evidence_refs": ["ev_missing"]})
        self.assertEqual(ctx.exception.code, "EVIDENCE_NOT_FOUND")
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record({**base, "kind": "guess"})
        self.assertEqual(ctx.exception.code, "INVALID_FACT_KIND")

    def test_fact_evidence_must_match_tenant_and_engagement(self) -> None:
        base = {
            "tenant_id": "t2", "engagement_id": "e1", "goal_id": "g1",
            "intent_id": "i1", "action_id": "a1", "kind": "observation",
            "statement": "cross tenant", "evidence_refs": [self.artifact.evidence_id],
        }
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record(base)
        self.assertEqual(ctx.exception.code, "EVIDENCE_SCOPE_MISMATCH")
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record({**base, "tenant_id": "t1", "engagement_id": "e2"})
        self.assertEqual(ctx.exception.code, "EVIDENCE_SCOPE_MISMATCH")

    def test_fact_evidence_integrity_checked_when_evidence_store_given(self) -> None:
        fake = _FakeEvidenceVerifier(ok=False)
        facts = FactStore(self.store, evidence_store=fake)
        with self.assertRaises(PlannerError) as ctx:
            facts.record({
                "tenant_id": "t1", "engagement_id": "e1", "goal_id": "g1",
                "intent_id": "i1", "action_id": "a1", "kind": "observation",
                "statement": "x", "evidence_refs": [self.artifact.evidence_id],
            })
        self.assertEqual(ctx.exception.code, "EVIDENCE_INVALID")
        self.assertEqual(self.store.list("facts"), [])

    def test_record_redacts_statement_and_data_and_links_evidence(self) -> None:
        secret = "sk-live-fact-secret-0123456789"
        fact = self.facts.record({
            "tenant_id": "t1", "engagement_id": "e1", "goal_id": "g1",
            "intent_id": "i1", "action_id": "a1", "kind": "observation",
            "statement": f"found api_key={secret} in config",
            "data": {"note": f"password={secret}"},
            "evidence_refs": [self.artifact.evidence_id],
        })
        self.assertNotIn(secret, fact["statement"])
        self.assertNotIn(secret, str(fact["data"]))
        links = self.store.list("evidence_links", tenant_id="t1", engagement_id="e1")
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["fact_id"], fact["fact_id"])
        self.assertEqual(links[0]["action_id"], "a1")
        self.assertEqual(links[0]["evidence_id"], self.artifact.evidence_id)
        self.assertTrue(self.store.events(type="fact.recorded"))

    def test_facts_are_immutable_but_idempotent_replay_returns_existing(self) -> None:
        doc = {
            "fact_id": "fact_fixed", "tenant_id": "t1", "engagement_id": "e1",
            "goal_id": "g1", "intent_id": "i1", "action_id": "a1",
            "kind": "observation", "statement": "scan ran",
            "evidence_refs": [self.artifact.evidence_id],
        }
        first = self.facts.record(doc)
        again = self.facts.record(dict(doc))
        self.assertEqual(first, again)
        self.assertEqual(len(self.store.list("facts")), 1)
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record({**doc, "statement": "changed"})
        self.assertEqual(ctx.exception.code, "FACT_IMMUTABLE")
        self.assertEqual(self.store.get("facts", "fact_fixed")["statement"], "scan ran")

    def test_trace_goal_to_intents_facts_and_evidence(self) -> None:
        goal = self.goals.create(title="Trace goal", tenant_id="t1", engagement_id="e1", run_id="run1")
        i1 = self.frontier.add_intent(goal_id=goal["goal_id"], tenant_id="t1", engagement_id="e1",
                                      kind="recon", tool="source.list")
        i2 = self.frontier.add_intent(goal_id=goal["goal_id"], tenant_id="t1", engagement_id="e1",
                                      kind="scan", tool="code.scan",
                                      depends_on=[i1["intent_id"]])
        self.facts.record({
            "tenant_id": "t1", "engagement_id": "e1", "goal_id": goal["goal_id"],
            "intent_id": i2["intent_id"], "action_id": "a2", "kind": "observation",
            "statement": "scan ran", "evidence_refs": [self.artifact.evidence_id],
        })
        trace = self.facts.trace(goal["goal_id"], tenant_id="t1", engagement_id="e1")
        self.assertEqual(trace["goal"]["goal_id"], goal["goal_id"])
        self.assertEqual(len(trace["intents"]), 2)
        self.assertEqual(len(trace["facts"]), 1)
        self.assertEqual(trace["evidence_ids"], [self.artifact.evidence_id])
        tree = trace["tree"]["intents"]
        scan_node = next(n for n in tree if n["intent_id"] == i2["intent_id"])
        self.assertEqual(len(scan_node["facts"]), 1)
        self.assertEqual(
            scan_node["facts"][0]["evidence_links"][0]["evidence_id"], self.artifact.evidence_id
        )
        # Wrong scope never returns another tenant's trace.
        with self.assertRaises(PlannerError) as ctx:
            self.facts.trace(goal["goal_id"], tenant_id="t2", engagement_id="e1")
        self.assertEqual(ctx.exception.code, "GOAL_NOT_FOUND")

    def test_fact_rejects_missing_or_cross_scope_goal_intent_and_action(self) -> None:
        base = {
            "tenant_id": "t1", "engagement_id": "e1", "goal_id": "g1",
            "intent_id": "i1", "action_id": "a1", "kind": "observation",
            "statement": "scan ran", "evidence_refs": [self.artifact.evidence_id],
        }
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record({**base, "goal_id": "g_missing"})
        self.assertEqual(ctx.exception.code, "GOAL_NOT_FOUND")
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record({**base, "intent_id": "i_missing"})
        self.assertEqual(ctx.exception.code, "INTENT_NOT_FOUND")
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record({**base, "intent_id": "i2"})
        self.assertEqual(ctx.exception.code, "INTENT_NOT_FOUND")
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record({**base, "goal_id": "g2"})
        self.assertEqual(ctx.exception.code, "GOAL_NOT_FOUND")
        self.goals.create(title="Other goal", tenant_id="t1", engagement_id="e1", run_id="run1", goal_id="g1b")
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record({**base, "goal_id": "g1b"})
        self.assertEqual(ctx.exception.code, "INTENT_GOAL_MISMATCH")
        self.store.put("actions", "act_other", {
            "id": "act_other", "tenant_id": "t2", "engagement_id": "e1", "tool": "source.list",
        }, tenant_id="t2", engagement_id="e1")
        with self.assertRaises(PlannerError) as ctx:
            self.facts.record({**base, "action_id": "act_other"})
        self.assertEqual(ctx.exception.code, "ACTION_SCOPE_MISMATCH")
        self.assertEqual(self.store.list("facts"), [])

    def test_record_normalizes_trusted_fields(self) -> None:
        fact = self.facts.record({
            "tenant_id": "t1", "engagement_id": "e1", "goal_id": "g1",
            "intent_id": "i1", "action_id": "a1", "kind": "observation",
            "statement": "scan ran", "evidence_refs": [self.artifact.evidence_id],
            "created_at": "1999-01-01T00:00:00.000Z", "schema_version": "0.1",
        })
        self.assertNotEqual(fact["created_at"], "1999-01-01T00:00:00.000Z")
        self.assertEqual(fact["schema_version"], "1.0")

    def test_fact_store_tenant_filtering(self) -> None:
        other = self._real_evidence("ev_other", tenant_id="t2", engagement_id="e1")
        self.facts.record({
            "tenant_id": "t1", "engagement_id": "e1", "goal_id": "g1", "intent_id": "i1",
            "action_id": "a", "statement": "t1", "evidence_refs": [self.artifact.evidence_id],
        })
        self.facts.record({
            "tenant_id": "t2", "engagement_id": "e1", "goal_id": "g2", "intent_id": "i2",
            "action_id": "a", "statement": "t2", "evidence_refs": [other.evidence_id],
        })
        t1 = self.facts.list(tenant_id="t1", engagement_id="e1")
        self.assertEqual(len(t1), 1)
        self.assertEqual(t1[0]["tenant_id"], "t1")


if __name__ == "__main__":
    unittest.main()
