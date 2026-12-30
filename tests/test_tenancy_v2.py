"""Cross-tenant isolation tests for memory, graph and evidence readings (V2-13)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aegis.evidence import EvidenceStore
from aegis.graph import AnchorStore, GraphError, GraphRepository
from aegis.memory import MemoryError_, SQLiteMemoryStore
from aegis.store import Store


def _seed_graph_store() -> Store:
    store = Store(":memory:")
    for tenant, engagement, suffix in (
        ("t1", "eng_1", "a"),
        ("t1", "eng_2", "b"),
        ("t2", "eng_9", "c"),
    ):
        store.put("engagements", engagement, {
            "engagement_id": engagement, "name": f"Eng {suffix}", "tenant_id": tenant,
        }, tenant_id=tenant, engagement_id=engagement)
        store.put("findings", f"fnd_{suffix}", {
            "finding_id": f"fnd_{suffix}", "tenant_id": tenant,
            "engagement_id": engagement, "title": f"finding-{suffix}",
            "severity": "high", "status": "VALIDATED",
        }, tenant_id=tenant, engagement_id=engagement)
        store.put("facts", f"fact_{suffix}", {
            "fact_id": f"fact_{suffix}", "tenant_id": tenant,
            "engagement_id": engagement, "kind": "note",
            "statement": f"statement-{suffix}", "evidence_refs": [],
        }, tenant_id=tenant, engagement_id=engagement)
        store.put("anchors", f"anc_{suffix}", {
            "anchor_id": f"anc_{suffix}", "tenant_id": tenant,
            "engagement_id": engagement, "asset": "repo:local/lab",
            "anchor": f"anchor-{suffix}", "kind": "asset", "evidence_refs": [],
        }, tenant_id=tenant, engagement_id=engagement)
    return store


class MemoryTenancyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")
        self.memory = SQLiteMemoryStore(self.store)
        self.m1 = self.memory.add(tenant_id="t1", engagement_id="eng_1", kind="fact",
                                  content="tenant one engagement one alpha")
        self.m2 = self.memory.add(tenant_id="t1", engagement_id="eng_2", kind="fact",
                                  content="tenant one engagement two alpha")
        self.m3 = self.memory.add(tenant_id="t2", engagement_id="eng_1", kind="fact",
                                  content="tenant two engagement one alpha")

    def tearDown(self) -> None:
        self.store.close()

    def test_search_never_crosses_tenants_or_engagements_unless_opted_in(self) -> None:
        strict = self.memory.search(tenant_id="t1", engagement_id="eng_1", query="alpha", top_k=10)
        self.assertEqual([r["memory_id"] for r in strict], [self.m1["memory_id"]])
        # Omitting engagement_id maps to the default bucket, not the whole tenant.
        omitted = self.memory.search(tenant_id="t1", query="alpha", top_k=10)
        self.assertEqual(omitted, [])
        cross = self.memory.search(
            tenant_id="t1", engagement_id="eng_1", query="alpha", top_k=10,
            allow_cross_engagement=True,
        )
        ids = {r["memory_id"] for r in cross}
        self.assertEqual(ids, {self.m1["memory_id"], self.m2["memory_id"]})
        self.assertNotIn(self.m3["memory_id"], ids)
        self.assertNotIn("tenant two", " ".join(r["content"] for r in cross))

    def test_list_and_invalidate_are_tenant_scoped(self) -> None:
        listed = self.memory.list("t1", engagement_id=None)
        self.assertEqual({m["memory_id"] for m in listed},
                         {self.m1["memory_id"], self.m2["memory_id"]})
        with self.assertRaises(MemoryError_):
            self.memory.invalidate(self.m3["memory_id"], tenant_id="t1", reason="test")
        self.memory.invalidate(self.m1["memory_id"], tenant_id="t1", reason="test")
        strict = self.memory.search(tenant_id="t1", engagement_id="eng_1", query="alpha", top_k=10)
        self.assertEqual(strict, [])
        # Tenant t2's record remains active and searchable.
        t2 = self.memory.search(tenant_id="t2", engagement_id="eng_1", query="alpha", top_k=10)
        self.assertEqual([r["memory_id"] for r in t2], [self.m3["memory_id"]])

    def test_raw_store_list_filters_tenant(self) -> None:
        docs = self.store.list("memories", tenant_id="t1", engagement_id=None)
        self.assertTrue(all(d.get("tenant_id") == "t1" for d in docs))
        self.assertEqual({d["memory_id"] for d in docs},
                         {self.m1["memory_id"], self.m2["memory_id"]})


class GraphTenancyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = _seed_graph_store()
        self.repo = GraphRepository(self.store)

    def tearDown(self) -> None:
        self.store.close()

    def test_build_excludes_other_tenants_and_engagements(self) -> None:
        graph = self.repo.build("eng_1", tenant_id="t1")
        ids = {node["id"] for node in graph["nodes"]}
        self.assertIn("finding:fnd_a", ids)
        self.assertIn("fact:fact_a", ids)
        self.assertIn("anchor:anc_a", ids)
        self.assertNotIn("finding:fnd_b", ids)  # same tenant, other engagement
        self.assertNotIn("finding:fnd_c", ids)  # other tenant, same engagement
        self.assertNotIn("fact:fact_c", ids)
        self.assertNotIn("anchor:anc_c", ids)
        # Omitting tenant_id defaults to the engagement's own tenant.
        graph_default = self.repo.build("eng_1")
        default_ids = {node["id"] for node in graph_default["nodes"]}
        self.assertIn("finding:fnd_a", default_ids)
        self.assertNotIn("finding:fnd_c", default_ids)

    def test_search_trace_is_tenant_and_engagement_scoped(self) -> None:
        results = self.repo.search_trace("eng_1", tenant_id="t1", query="statement-a")
        self.assertEqual({r["node_id"] for r in results}, {"fact:fact_a"})
        self.assertNotIn("fact:fact_c", {r["node_id"] for r in results})
        # A t2 search for its own engagement sees only t2 data.
        t2_results = self.repo.search_trace("eng_9", tenant_id="t2", query="statement")
        self.assertEqual({r["node_id"] for r in t2_results}, {"fact:fact_c"})
        # A t2 caller cannot read t1's engagement even by asking for its id.
        self.assertEqual(self.repo.search_trace("eng_1", tenant_id="t2", query="statement"), [])
        # A blank tenant is not silently widened to another tenant.
        self.assertEqual(self.repo.search_trace("eng_1", tenant_id="", query="statement"), [])

    def test_anchor_store_is_tenant_scoped(self) -> None:
        anchors = AnchorStore(self.store)
        self.store.put("evidence", "ev_t1", {
            "evidence_id": "ev_t1", "tenant_id": "t1", "engagement_id": "eng_1",
        }, tenant_id="t1", engagement_id="eng_1")
        created = anchors.add(
            tenant_id="t1", engagement_id="eng_1", asset="repo:local/lab",
            anchor="new anchor t1", evidence_refs=["ev_t1"],
        )
        self.assertEqual(created["tenant_id"], "t1")
        listed_t1 = anchors.list(tenant_id="t1", engagement_id="eng_1")
        listed_t2 = anchors.list(tenant_id="t2", engagement_id="eng_1")
        self.assertIn(created["anchor_id"], {a["anchor_id"] for a in listed_t1})
        self.assertNotIn(created["anchor_id"], {a["anchor_id"] for a in listed_t2})
        # A t2 caller cannot cite t1 evidence.
        with self.assertRaises(GraphError) as ctx:
            anchors.add(
                tenant_id="t2", engagement_id="eng_1", asset="repo:local/lab",
                anchor="cross tenant", evidence_refs=["ev_t1"],
            )
        self.assertEqual(ctx.exception.code, "EVIDENCE_SCOPE_MISMATCH")


class EvidenceTenancyTests(unittest.TestCase):
    def test_retention_plan_and_meta_reads_do_not_cross_tenants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp) / "evidence")
            a = store.put(b'{"v": 1}', kind="tool_output", media_type="application/json",
                          engagement_id="eng_1", tenant_id="t1", actor="agent:t")
            b = store.put(b'{"v": 2}', kind="tool_output", media_type="application/json",
                          engagement_id="eng_1", tenant_id="t2", actor="agent:t")
            import json
            for art in (a, b):
                meta = store.meta_path(art.engagement_id, art.evidence_id)
                data = json.loads(meta.read_text(encoding="utf-8"))
                data["created_at"] = "2020-01-01T00:00:00Z"
                meta.write_text(json.dumps(data), encoding="utf-8")
            plan = store.retention_plan(now="2030-01-01T00:00:00Z", tenant_id="t2")
            evidence_ids = {eid for c in plan["candidates"] for eid in c["evidence_ids"]}
            self.assertEqual(evidence_ids, {b.evidence_id})
            self.assertNotIn(a.evidence_id, evidence_ids)


if __name__ == "__main__":
    unittest.main()
