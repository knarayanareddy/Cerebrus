"""Tests for V2-09 anchors, goals/intents/facts graph nodes and worker trace search."""
from __future__ import annotations

import json
import unittest

from aegis.graph import AnchorStore, GraphError, GraphRepository
from aegis.store import Store


def _build_store() -> Store:
    store = Store(":memory:")
    store.put("engagements", "eng_1", {"engagement_id": "eng_1", "name": "Lab",
                                       "tenant_id": "t1"}, tenant_id="t1", engagement_id="eng_1")
    store.put("assets", "ast_1", {"asset_id": "ast_1", "engagement_id": "eng_1",
                                  "tenant_id": "t1", "kind": "repo",
                                  "identifier": "repo:local/lab"}, tenant_id="t1",
              engagement_id="eng_1")
    store.put("goals", "goal_1", {"goal_id": "goal_1", "tenant_id": "t1",
                                  "engagement_id": "eng_1", "run_id": "run_1",
                                  "title": "Assess lab", "status": "ACTIVE"},
              tenant_id="t1", engagement_id="eng_1")
    store.put("intents", "int_1", {"intent_id": "int_1", "goal_id": "goal_1",
                                   "tenant_id": "t1", "engagement_id": "eng_1",
                                   "kind": "code_scan", "tool": "code.scan",
                                   "status": "COMPLETED", "lease_owner": "worker-1",
                                   "fence_token": 2}, tenant_id="t1", engagement_id="eng_1")
    store.put("intents", "int_2", {"intent_id": "int_2", "goal_id": "goal_1",
                                   "tenant_id": "t1", "engagement_id": "eng_1",
                                   "kind": "http_probe", "tool": "http.observe",
                                   "status": "PENDING", "lease_owner": "worker-2"},
              tenant_id="t1", engagement_id="eng_1")
    store.put("actions", "act_1", {"id": "act_1", "engagement_id": "eng_1",
                                   "tenant_id": "t1", "objective_id": "obj_missing",
                                   "intent_id": "int_1", "tool": "code.scan",
                                   "outcome": "executed", "actor": "worker-1"},
              tenant_id="t1", engagement_id="eng_1")
    store.put("facts", "fact_1", {
        "fact_id": "fact_1", "tenant_id": "t1", "engagement_id": "eng_1",
        "goal_id": "goal_1", "intent_id": "int_1", "action_id": "act_1",
        "kind": "finding", "asset": "repo:local/lab",
        "statement": "Found secret token=sk-graph-fact-secret-123456 in app.py",
        "evidence_refs": ["ev_1"], "provenance": {"worker": "worker-1", "authoritative": False},
    }, tenant_id="t1", engagement_id="eng_1")
    store.put("anchors", "anc_1", {
        "anchor_id": "anc_1", "tenant_id": "t1", "engagement_id": "eng_1",
        "asset": "repo:local/lab", "anchor": "endpoint /search password=anchor-secret",
        "kind": "endpoint", "evidence_refs": ["ev_1"],
    }, tenant_id="t1", engagement_id="eng_1")
    store.put("evidence", "ev_1", {"evidence_id": "ev_1", "tenant_id": "t1",
                                    "engagement_id": "eng_1", "kind": "tool_output"},
              tenant_id="t1", engagement_id="eng_1")
    store.put("facts", "fact_actor", {
        "fact_id": "fact_actor", "tenant_id": "t1", "engagement_id": "eng_1",
        "goal_id": "goal_1", "intent_id": "int_1", "action_id": "act_1",
        "kind": "note", "asset": "repo:local/lab",
        "statement": "Engine fact with actor-style provenance",
        "evidence_refs": ["ev_1"], "provenance": {"actor": "worker-1", "authoritative": False},
    }, tenant_id="t1", engagement_id="eng_1")
    # Other-tenant documents in the same engagement must never leak.
    store.put("findings", "fnd_other", {"finding_id": "fnd_other", "engagement_id": "eng_1",
                                        "tenant_id": "t2", "title": "other tenant secret"},
              tenant_id="t2", engagement_id="eng_1")
    store.put("facts", "fact_other", {"fact_id": "fact_other", "tenant_id": "t2",
                                      "engagement_id": "eng_1", "goal_id": "goal_other",
                                      "intent_id": "int_other", "action_id": "act_other",
                                      "kind": "note", "asset": "repo:local/lab",
                                      "statement": "other tenant fact", "evidence_refs": ["ev_x"],
                                      "provenance": {"worker": "worker-1"}},
              tenant_id="t2", engagement_id="eng_1")
    store.put("anchors", "anc_other", {"anchor_id": "anc_other", "tenant_id": "t2",
                                       "engagement_id": "eng_1", "asset": "repo:local/lab",
                                       "anchor": "other tenant anchor", "kind": "asset",
                                       "evidence_refs": []},
              tenant_id="t2", engagement_id="eng_1")
    return store


class GraphV2Tests(unittest.TestCase):
    def setUp(self):
        self.store = _build_store()
        self.repo = GraphRepository(self.store)

    def tearDown(self):
        self.store.close()

    def test_goal_intent_fact_anchor_nodes_edges_and_redaction(self):
        graph = self.repo.build("eng_1", tenant_id="t1")
        ids = [n["id"] for n in graph["nodes"]]
        self.assertEqual(ids, sorted(ids))
        for expected in ("goal:goal_1", "intent:int_1", "intent:int_2", "fact:fact_1",
                         "action:act_1", "anchor:anc_1", "asset:repo:local/lab"):
            self.assertIn(expected, ids)
        self.assertNotIn("finding:fnd_other", ids)
        self.assertNotIn("fact:fact_other", ids)
        self.assertNotIn("anchor:anc_other", ids)
        edges = {(e["source"], e["target"], e["type"]) for e in graph["edges"]}
        self.assertIn(("engagement:eng_1", "goal:goal_1", "HAS_GOAL"), edges)
        self.assertIn(("goal:goal_1", "intent:int_1", "HAS_INTENT"), edges)
        self.assertIn(("intent:int_1", "fact:fact_1", "PRODUCED_FACT"), edges)
        self.assertIn(("fact:fact_1", "action:act_1", "RECORDED_BY_ACTION"), edges)
        self.assertIn(("fact:fact_1", "asset:repo:local/lab", "ABOUT_ASSET"), edges)
        self.assertIn(("intent:int_1", "action:act_1", "EXECUTED_ACTION"), edges)
        self.assertIn(("asset:repo:local/lab", "anchor:anc_1", "HAS_ANCHOR"), edges)
        blob = json.dumps(graph)
        self.assertNotIn("sk-graph-fact-secret-123456", blob)
        self.assertNotIn("anchor-secret", blob)
        fact_node = next(n for n in graph["nodes"] if n["id"] == "fact:fact_1")
        self.assertIn("[REDACTED]", fact_node["label"])
        self.assertEqual(fact_node["attributes"]["worker"], "worker-1")
        anchor_node = next(n for n in graph["nodes"] if n["id"] == "anchor:anc_1")
        self.assertIn("[REDACTED]", anchor_node["label"])
        # Deterministic output.
        self.assertEqual(graph, self.repo.build("eng_1", tenant_id="t1"))

    def test_explicit_tenant_filter_excludes_other_tenant(self):
        other = self.repo.build("eng_1", tenant_id="t2")
        other_ids = [n["id"] for n in other["nodes"]]
        self.assertIn("finding:fnd_other", other_ids)
        self.assertIn("fact:fact_other", other_ids)
        self.assertIn("anchor:anc_other", other_ids)
        self.assertNotIn("fact:fact_1", other_ids)
        self.assertNotIn("anchor:anc_1", other_ids)

    def test_anchor_store_validation_scope_and_redaction(self):
        anchors = AnchorStore(self.store)
        added = anchors.add(tenant_id="t1", engagement_id="eng_1", asset="repo:local/lab",
                            anchor="entry point /admin token=sk-anchor-store-999999",
                            kind="endpoint", evidence_refs=["ev_1"], actor="agent:planner")
        self.assertNotIn("sk-anchor-store-999999", json.dumps(added))
        self.assertIn("[REDACTED]", added["anchor"])
        listed = anchors.list(tenant_id="t1", engagement_id="eng_1")
        self.assertEqual(len(listed), 2)
        self.assertEqual([a["anchor_id"] for a in listed], sorted(a["anchor_id"] for a in listed))
        self.assertNotIn("anc_other", [a["anchor_id"] for a in listed])
        self.assertEqual(anchors.list(tenant_id="t2", engagement_id="eng_1")[0]["anchor_id"], "anc_other")
        for kwargs in (
            {"tenant_id": "", "engagement_id": "eng_1", "asset": "a", "anchor": "x"},
            {"tenant_id": "t1", "engagement_id": "", "asset": "a", "anchor": "x"},
            {"tenant_id": "t1", "engagement_id": "eng_1", "asset": "", "anchor": "x"},
            {"tenant_id": "t1", "engagement_id": "eng_1", "asset": "a", "anchor": "  "},
            {"tenant_id": "t1", "engagement_id": "eng_1", "asset": "a", "anchor": "x",
             "evidence_refs": "ev_1"},
        ):
            with self.assertRaises(GraphError):
                anchors.add(**kwargs)
        with self.assertRaises(GraphError):
            anchors.list(tenant_id="", engagement_id="eng_1")
        # Missing and cross-tenant evidence refs fail closed.
        with self.assertRaises(GraphError) as ctx:
            anchors.add(tenant_id="t1", engagement_id="eng_1", asset="repo:local/lab",
                        anchor="missing evidence", evidence_refs=["ev_missing"])
        self.assertEqual(ctx.exception.code, "EVIDENCE_NOT_FOUND")
        self.store.put("evidence", "ev_other_tenant", {"evidence_id": "ev_other_tenant",
                                                        "tenant_id": "t2", "engagement_id": "eng_1"},
                       tenant_id="t2", engagement_id="eng_1")
        with self.assertRaises(GraphError) as ctx2:
            anchors.add(tenant_id="t1", engagement_id="eng_1", asset="repo:local/lab",
                        anchor="cross-tenant evidence", evidence_refs=["ev_other_tenant"])
        self.assertEqual(ctx2.exception.code, "EVIDENCE_SCOPE_MISMATCH")

    def test_worker_trace_search_filters_and_tenant_isolation(self):
        trace = self.repo.search_trace("eng_1", tenant_id="t1", worker="worker-1")
        node_ids = [n["node_id"] for n in trace]
        self.assertIn("intent:int_1", node_ids)
        self.assertIn("fact:fact_1", node_ids)
        self.assertIn("fact:fact_actor", node_ids)
        actor_fact = self.repo.search_trace("eng_1", tenant_id="t1", fact_id="fact_actor")
        self.assertEqual(actor_fact[0]["attributes"]["worker"], "worker-1")
        self.assertIn("action:act_1", node_ids)
        self.assertNotIn("intent:int_2", node_ids)
        self.assertNotIn("fact:fact_other", node_ids)
        self.assertNotIn("anchor:anc_1", node_ids)
        self.assertTrue(all("sk-graph-fact-secret-123456" not in json.dumps(n) for n in trace))
        by_intent = self.repo.search_trace("eng_1", tenant_id="t1", intent_id="int_1")
        self.assertEqual({n["node_id"] for n in by_intent}, {"intent:int_1", "fact:fact_1", "fact:fact_actor", "action:act_1"})
        by_fact = self.repo.search_trace("eng_1", tenant_id="t1", fact_id="fact_1")
        self.assertEqual([n["node_id"] for n in by_fact], ["fact:fact_1"])
        self.assertEqual(by_fact[0]["citations"], ["fact_1"])
        by_action = self.repo.search_trace("eng_1", tenant_id="t1", action_id="act_1")
        self.assertEqual({n["node_id"] for n in by_action}, {"action:act_1", "fact:fact_1", "fact:fact_actor"})
        by_type = self.repo.search_trace("eng_1", tenant_id="t1", node_type="anchor")
        self.assertEqual([n["node_id"] for n in by_type], ["anchor:anc_1"])
        by_query = self.repo.search_trace("eng_1", tenant_id="t1", query="code_scan")
        self.assertIn("intent:int_1", [n["node_id"] for n in by_query])
        self.assertNotIn("intent:int_2", [n["node_id"] for n in by_query])
        limited = self.repo.search_trace("eng_1", tenant_id="t1", limit=1)
        self.assertEqual(len(limited), 1)
        self.assertEqual(self.repo.search_trace("eng_1", tenant_id="t1", query="no-such-node"), [])
        # Other tenant trace never sees t1 nodes, even with matching worker.
        other = self.repo.search_trace("eng_1", tenant_id="t2", worker="worker-1")
        self.assertEqual([n["node_id"] for n in other], ["fact:fact_other"])
        for bad in (0, -1, 1001, True, "5"):
            with self.assertRaises(GraphError):
                self.repo.search_trace("eng_1", tenant_id="t1", limit=bad)
        with self.assertRaises(GraphError):
            self.repo.search_trace("eng_1", tenant_id="t1", query="  ")
        with self.assertRaises(GraphError):
            self.repo.search_trace("", tenant_id="t1")


if __name__ == "__main__":
    unittest.main()
