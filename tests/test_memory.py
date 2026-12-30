"""Tests for semantic memory (SQLite fallback and optional pgvector)."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from unittest import mock

from aegis.memory import (
    EMBEDDING_DIM,
    MemoryError_,
    PgVectorMemoryStore,
    SQLiteMemoryStore,
    cosine_similarity,
    embed_text,
    summarize_chain,
)
from aegis.models import new_id
from aegis.store import Store


class EmbeddingTests(unittest.TestCase):
    def test_embedding_is_deterministic_and_unit_length(self):
        first = embed_text("SQL injection in search query")
        second = embed_text("SQL injection in search query")
        self.assertEqual(first, second)
        self.assertEqual(len(first), EMBEDDING_DIM)
        self.assertAlmostEqual(sum(v * v for v in first), 1.0, places=5)
        self.assertEqual(embed_text(""), [0.0] * EMBEDDING_DIM)

    def test_cosine_similarity(self):
        a = embed_text("sql injection query")
        b = embed_text("sql injection query parameter")
        c = embed_text("banana smoothie recipe")
        self.assertGreater(cosine_similarity(a, b), cosine_similarity(a, c))
        self.assertEqual(cosine_similarity(a, [0.0] * EMBEDDING_DIM), 0.0)


class SQLiteMemoryStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.tmp.name, "memory.db"))
        self.memory = SQLiteMemoryStore(self.store)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_add_redacts_content_and_metadata_and_logs_event(self):
        secret = "sk-live-memory-secret-abcdef123456"
        memory = self.memory.add(
            tenant_id="tenant-a", engagement_id="eng_1", kind="lesson",
            content=f"Never log api_key={secret} in reports",
            metadata={"note": f"password=anothersecret999", "file": "app.py"},
            source_run_id="run_1", actor="agent:planner",
        )
        self.assertNotIn(secret, memory["content"])
        self.assertIn("[REDACTED]", memory["content"])
        self.assertNotIn("anothersecret999", json.dumps(memory["metadata"]))
        stored = self.store.get("memories", memory["memory_id"])
        self.assertNotIn(secret, json.dumps(stored))
        self.assertEqual(stored["validity"], "active")
        self.assertEqual(len(stored["embedding"]), EMBEDDING_DIM)
        events = self.store.events(type="memory.created")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["payload"]["memory_id"], memory["memory_id"])
        self.assertNotIn(secret, json.dumps(events[0]))

    def test_validation_errors(self):
        with self.assertRaises(MemoryError_) as ctx:
            self.memory.add(tenant_id="", kind="lesson", content="text")
        self.assertEqual(ctx.exception.code, "TENANT_REQUIRED")
        with self.assertRaises(MemoryError_) as ctx:
            self.memory.add(tenant_id="t", kind="lesson", content="   ")
        self.assertEqual(ctx.exception.code, "CONTENT_REQUIRED")
        with self.assertRaises(MemoryError_) as ctx:
            self.memory.add(tenant_id="t", kind="lesson", content="x" * 32769)
        self.assertEqual(ctx.exception.code, "CONTENT_TOO_LARGE")
        with self.assertRaises(MemoryError_) as ctx:
            self.memory.add(tenant_id="t", kind="", content="x")
        self.assertEqual(ctx.exception.code, "KIND_REQUIRED")
        with self.assertRaises(MemoryError_) as ctx:
            self.memory.search(tenant_id="", query="q")
        self.assertEqual(ctx.exception.code, "TENANT_REQUIRED")
        with self.assertRaises(MemoryError_) as ctx:
            self.memory.search(tenant_id="t", query="q", top_k=0)
        self.assertEqual(ctx.exception.code, "INVALID_TOP_K")

    def test_tenant_isolation_and_engagement_filter(self):
        a = self.memory.add(tenant_id="tenant-a", engagement_id="eng_1", kind="lesson",
                            content="SQL injection follows string formatting in queries")
        self.memory.add(tenant_id="tenant-b", engagement_id="eng_2", kind="lesson",
                        content="SQL injection follows string formatting in queries")
        self.memory.add(tenant_id="tenant-a", engagement_id="eng_other", kind="lesson",
                        content="Unrelated banana recipe for smoothies")
        b = [doc for doc in self.memory.list("tenant-b")]
        self.assertEqual(len(b), 1)
        b_id = b[0]["memory_id"]
        hits_a = self.memory.search(tenant_id="tenant-a", query="sql injection query", top_k=10,
                                    allow_cross_engagement=True)
        self.assertTrue(hits_a)
        self.assertEqual(hits_a[0]["memory_id"], a["memory_id"])
        self.assertNotIn(b_id, [h["memory_id"] for h in hits_a])
        self.assertTrue(all(h["memory_id"] in {a["memory_id"], *[m["memory_id"] for m in self.memory.list("tenant-a")]} for h in hits_a))
        # Tenant B only sees its own memory.
        hits_b = self.memory.search(tenant_id="tenant-b", query="sql injection query", top_k=10,
                                    allow_cross_engagement=True)
        self.assertEqual([h["memory_id"] for h in hits_b], [b_id])
        # Engagement filter is strict; omitted engagement never spans engagements.
        hits_eng = self.memory.search(tenant_id="tenant-a", engagement_id="eng_1",
                                      query="sql injection query", top_k=10)
        self.assertEqual([h["memory_id"] for h in hits_eng], [a["memory_id"]])
        self.assertEqual(self.memory.search(tenant_id="tenant-a", query="sql injection query"), [])
        self.assertEqual(self.memory.search(tenant_id="tenant-c", query="anything",
                                            allow_cross_engagement=True), [])
        events = self.store.events(type="memory.retrieved")
        self.assertEqual(len(events), 5)
        self.assertEqual(events[-1]["payload"]["returned"], [])

    def test_kinds_filter_and_ordering(self):
        relevant = self.memory.add(tenant_id="t", kind="lesson",
                                   content="sql injection query: sql injection query in search query parameters")
        self.memory.add(tenant_id="t", kind="lesson", content="banana smoothie recipe")
        procedure = self.memory.add(tenant_id="t", kind="procedure",
                                    content="SQL injection verification procedure for query parameters")
        hits = self.memory.search(tenant_id="t", query="sql injection query", top_k=5)
        self.assertEqual(hits[0]["memory_id"], relevant["memory_id"])
        self.assertIn(procedure["memory_id"], [h["memory_id"] for h in hits])
        only_procedures = self.memory.search(tenant_id="t", query="sql injection query",
                                             top_k=5, kinds=["procedure"])
        self.assertEqual([h["memory_id"] for h in only_procedures], [procedure["memory_id"]])
        self.assertEqual(self.memory.search(tenant_id="t", query="sql injection query",
                                            kinds=["unknown"]), [])
        # top_k bound is applied after deterministic sorting.
        self.assertEqual(len(self.memory.search(tenant_id="t", query="sql injection query", top_k=1)), 1)

    def test_delete_is_tenant_scoped(self):
        memory = self.memory.add(tenant_id="tenant-a", kind="lesson", content="keep me")
        self.assertFalse(self.memory.delete(memory["memory_id"], tenant_id="tenant-b"))
        self.assertIsNotNone(self.store.get("memories", memory["memory_id"]))
        self.assertTrue(self.memory.delete(memory["memory_id"], tenant_id="tenant-a"))
        self.assertIsNone(self.store.get("memories", memory["memory_id"]))
        self.assertFalse(self.memory.delete(memory["memory_id"], tenant_id="tenant-a"))

    def test_list_is_tenant_scoped(self):
        self.memory.add(tenant_id="tenant-a", engagement_id="e1", kind="lesson", content="one")
        self.memory.add(tenant_id="tenant-b", engagement_id="e1", kind="lesson", content="two")
        listed = self.memory.list("tenant-a")
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["content"], "one")

    def test_custom_embedder_is_validated(self):
        bad = SQLiteMemoryStore(self.store, embedder=lambda _text: [1.0, 2.0])
        with self.assertRaises(MemoryError_) as ctx:
            bad.add(tenant_id="t", kind="lesson", content="text")
        self.assertEqual(ctx.exception.code, "INVALID_EMBEDDING")

    def test_summarize_chain_is_bounded_redacted_and_not_authoritative(self):
        events = [
            {"event_id": f"evt_{i}", "type": "action.executed", "occurred_at": f"2026-01-01T00:00:{i:02d}Z",
             "payload": {"secret": "sk-summary-secret-123456"}}
            for i in range(30)
        ]
        summary = summarize_chain(events, max_events=20, max_chars=4000)
        self.assertEqual(summary["event_count"], 20)
        self.assertEqual(summary["source_event_count"], 30)
        self.assertTrue(summary["truncated"])
        self.assertEqual(summary["event_ids"][0], "evt_10")
        self.assertEqual(summary["event_ids"][-1], "evt_29")
        self.assertFalse(summary["authoritative"])
        self.assertGreater(summary["token_estimate"], 0)
        self.assertNotIn("sk-summary-secret-123456", json.dumps(summary))
        # Summaries are pure: inputs are not modified and no state is created.
        self.assertEqual(events[0]["event_id"], "evt_0")
        with self.assertRaises(MemoryError_):
            summarize_chain(events, max_events=0)


def _load_pg_helper():
    """Start pgserver via tests.pg_support when available, else locally."""
    try:
        from tests import pg_support  # type: ignore

        for attr in ("pg_dsn", "start_pgserver", "start_pg"):
            fn = getattr(pg_support, attr, None)
            if callable(fn):
                dsn = fn()
                if isinstance(dsn, str):
                    return None, dsn
                if isinstance(dsn, tuple) and len(dsn) >= 2:
                    return dsn[0], dsn[1]
    except Exception:
        pass
    try:
        import psycopg  # type: ignore  # noqa: F401
        import pgserver  # type: ignore
    except Exception:
        return None, None
    tmp = tempfile.mkdtemp(prefix="aegis_pg_mem_")
    try:
        server = pgserver.get_server(tmp, cleanup_mode="delete")
        return server, server.get_uri()
    except Exception:
        return None, None


class PgVectorMemoryStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.dsn = _load_pg_helper()
        if not cls.dsn:
            raise unittest.SkipTest("pgserver/psycopg unavailable; install test venv")
        import psycopg  # type: ignore

        cls.psycopg = psycopg
        migrations_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "migrations")
        sql_parts: list[str] = []
        for name in ("0001_init.sql", "0002_job_fence.sql", "0003_planner.sql"):
            path = os.path.join(migrations_dir, name)
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as handle:
                    sql_parts.append(handle.read())
        sql = "\n".join(sql_parts)
        if not sql:
            sql = (
                "CREATE EXTENSION IF NOT EXISTS vector;\n"
                "CREATE TABLE IF NOT EXISTS memories ("
                "memory_id text primary key, tenant_id text not null, "
                "engagement_id text not null default '', kind text not null, "
                "content text not null, metadata jsonb not null default '{}', "
                "embedding vector(64), source_run_id text, "
                "created_at timestamptz not null default now());\n"
            )
        with psycopg.connect(cls.dsn, autocommit=True) as conn:
            conn.execute(sql)

    @classmethod
    def tearDownClass(cls):
        server = getattr(cls, "server", None)
        if server is not None:
            try:
                server.cleanup()
            except Exception:
                pass

    def setUp(self):
        self.memory = PgVectorMemoryStore(self.dsn)
        self.tenant = f"pg-tenant-{new_id('t')[-6:]}"

    def tearDown(self):
        self.memory.close()

    def test_add_search_redaction_and_tenant_isolation(self):
        secret = "sk-pg-memory-secret-abcdef123456"
        added = self.memory.add(tenant_id=self.tenant, engagement_id="eng_1", kind="lesson",
                                content=f"SQL injection lesson with api_key={secret}",
                                metadata={"password": "metasecret999"}, source_run_id="run_9")
        self.assertNotIn(secret, added["content"])
        self.assertIn("[REDACTED]", added["content"])
        other_tenant = self.tenant + "-other"
        self.memory.add(tenant_id=other_tenant, engagement_id="eng_1", kind="lesson",
                        content="SQL injection lesson with api_key=other-tenant-secret")
        self.memory.add(tenant_id=self.tenant, engagement_id="eng_1", kind="lesson",
                        content="banana smoothie recipe")
        hits = self.memory.search(tenant_id=self.tenant, engagement_id="eng_1",
                                  query="sql injection lesson", top_k=5)
        self.assertEqual(len(hits), 2)
        self.assertEqual(hits[0]["memory_id"], added["memory_id"])
        self.assertTrue(all(h["memory_id"] != "" for h in hits))
        self.assertEqual(set(h["content"] for h in hits if "other-tenant-secret" in h["content"]), set())
        self.assertEqual(hits[0]["embedding_version"], hits[-1]["embedding_version"])
        # engagement filter
        self.assertEqual(self.memory.search(tenant_id=self.tenant, engagement_id="missing",
                                            query="sql injection"), [])
        # omitted engagement is strict (empty bucket), never whole-tenant
        self.assertEqual(self.memory.search(tenant_id=self.tenant, query="sql injection"), [])
        # kinds filter
        only = self.memory.search(tenant_id=self.tenant, engagement_id="eng_1",
                                  query="banana", kinds=["procedure"])
        self.assertEqual(only, [])
        # list and tenant-scoped delete
        listed = self.memory.list(self.tenant)
        self.assertEqual(len(listed), 2)
        self.assertFalse(self.memory.delete(added["memory_id"], tenant_id=other_tenant))
        self.assertTrue(self.memory.delete(added["memory_id"], tenant_id=self.tenant))
        remaining = self.memory.list(self.tenant)
        self.assertEqual([m["memory_id"] for m in remaining if m["memory_id"] == added["memory_id"]], [])

    def test_invalidation_mixed_versions_reindex_and_cross_engagement(self):
        class _FakeProvider:
            name = "fake"
            model = "fake-embed-v1"

            def __init__(self, dims):
                self.dims = dims

            def embedding_version(self, dimensions=None):
                return f"fake:fake-embed-v1:{dimensions or self.dims}"

            def embed(self, text):
                vector = [0.0] * self.dims
                vector[sum(ord(ch) for ch in str(text)) % self.dims] = 1.0
                return vector

        a = self.memory.add(tenant_id=self.tenant, engagement_id="eng_1", kind="lesson",
                            content="SQL injection lesson one")
        b = self.memory.add(tenant_id=self.tenant, engagement_id="eng_2", kind="lesson",
                            content="SQL injection lesson two")
        strict = self.memory.search(tenant_id=self.tenant, engagement_id="eng_1",
                                    query="SQL injection", top_k=10)
        self.assertEqual([h["memory_id"] for h in strict], [a["memory_id"]])
        expanded = self.memory.search(tenant_id=self.tenant, engagement_id="eng_1",
                                      query="SQL injection", top_k=10, allow_cross_engagement=True)
        self.assertEqual({h["memory_id"] for h in expanded}, {a["memory_id"], b["memory_id"]})
        self.assertEqual(self.memory.search(tenant_id=self.tenant + "-other", engagement_id="eng_1",
                                            query="SQL injection"), [])
        # Mixed embedding versions fail closed until explicit reindex.
        other = PgVectorMemoryStore(self.dsn, embedding_provider=_FakeProvider(8))
        try:
            other.add(tenant_id=self.tenant, engagement_id="eng_1", kind="lesson",
                      content="SQL injection lesson from new provider")
            with self.assertRaises(MemoryError_) as ctx:
                other.search(tenant_id=self.tenant, engagement_id="eng_1", query="SQL injection")
            self.assertEqual(ctx.exception.code, "EMBEDDING_VERSION_MISMATCH")
            result = other.reindex(tenant_id=self.tenant)
            self.assertGreaterEqual(result["reindexed"], 3)
            self.assertEqual(result["to_version"], "fake:fake-embed-v1:8")
            hits = other.search(tenant_id=self.tenant, engagement_id="eng_1", query="SQL injection")
            self.assertTrue(hits)
            self.assertTrue(all(h["embedding_version"] == "fake:fake-embed-v1:8" for h in hits))
            with self.assertRaises(MemoryError_) as ctx:
                other.invalidate(a["memory_id"], tenant_id=self.tenant + "-other")
            self.assertEqual(ctx.exception.code, "MEMORY_NOT_FOUND")
            other.invalidate(a["memory_id"], tenant_id=self.tenant, reason="stale")
            after = other.search(tenant_id=self.tenant, engagement_id="eng_1", query="SQL injection")
            self.assertNotIn(a["memory_id"], [h["memory_id"] for h in after])
        finally:
            other.close()

    def test_content_validation(self):
        with self.assertRaises(MemoryError_):
            self.memory.add(tenant_id="", kind="lesson", content="x")
        with self.assertRaises(MemoryError_):
            self.memory.add(tenant_id=self.tenant, kind="lesson", content="x" * 32769)

    def test_missing_psycopg_raises_clear_error(self):
        with mock.patch.dict("sys.modules", {"psycopg": None}):
            with self.assertRaises(MemoryError_) as ctx:
                PgVectorMemoryStore(self.dsn)
            self.assertEqual(ctx.exception.code, "PSYCOPG_REQUIRED")


if __name__ == "__main__":
    unittest.main()
