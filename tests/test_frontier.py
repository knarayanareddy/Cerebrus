"""V2-07/V2-08 frontier lease, fencing and dependency tests."""
from __future__ import annotations

import multiprocessing
import os
import tempfile
import threading
import unittest

from aegis.frontier import Frontier, FrontierError
from aegis.store import Store


def _mp_claim_worker(db: str, tenant_id: str, engagement_id: str, out) -> None:
    store = Store(db)
    try:
        frontier = Frontier(store, lease_seconds=60)
        claimed: list[str] = []
        while True:
            doc = frontier.claim("mp-worker", tenant_id=tenant_id, engagement_id=engagement_id)
            if doc is None:
                break
            claimed.append(doc["intent_id"])
        out.put(claimed)
    finally:
        store.close()


class _Clock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class FrontierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")
        self.clock = _Clock()
        self.frontier = Frontier(self.store, now_fn=self.clock, lease_seconds=10, max_attempts=2)

    def tearDown(self) -> None:
        self.store.close()

    def _add(self, kind: str = "scan", deps=None, priority: int = 0, **kw) -> dict:
        return self.frontier.add_intent(
            goal_id=kw.pop("goal_id", "goal_1"),
            tenant_id=kw.pop("tenant_id", "t1"),
            engagement_id=kw.pop("engagement_id", "e1"),
            kind=kind, tool="code.scan", description="intent", parameters={},
            depends_on=deps or [], priority=priority, **kw,
        )

    def test_add_validates_scope_and_dependencies(self) -> None:
        with self.assertRaises(FrontierError) as ctx:
            self._add(tenant_id="")
        self.assertEqual(ctx.exception.code, "TENANT_REQUIRED")
        with self.assertRaises(FrontierError) as ctx:
            self._add(deps=["missing"])
        self.assertEqual(ctx.exception.code, "DEPENDENCY_NOT_FOUND")
        other = self._add(tenant_id="t2")
        with self.assertRaises(FrontierError) as ctx:
            self._add(deps=[other["intent_id"]])
        self.assertEqual(ctx.exception.code, "DEPENDENCY_NOT_FOUND")
        doc = self._add()
        self.assertEqual(doc["status"], "PENDING")
        self.assertEqual(doc["fence_token"], 0)
        self.assertEqual(self.store.get("intents", doc["intent_id"])["kind"], "scan")

    def test_claim_respects_dependencies_and_priority(self) -> None:
        first = self._add("recon", priority=0)
        child = self._add("scan", deps=[first["intent_id"]], priority=5)
        claimed = self.frontier.claim("w1", tenant_id="t1", engagement_id="e1")
        self.assertEqual(claimed["intent_id"], first["intent_id"])
        # Child dependency not completed yet -> only reclaim/other pending allowed; none here.
        self.assertIsNone(self.frontier.claim("w1", tenant_id="t1", engagement_id="e1"))
        self.frontier.complete(first["intent_id"], "w1", claimed["fence_token"])
        claimed_child = self.frontier.claim("w1", tenant_id="t1", engagement_id="e1")
        self.assertEqual(claimed_child["intent_id"], child["intent_id"])
        self.assertEqual(claimed_child["fence_token"], 1)
        self.assertEqual(claimed_child["attempts"], 1)

    def test_claim_priority_order(self) -> None:
        low = self._add("low", priority=1)
        high = self._add("high", priority=9)
        claimed = self.frontier.claim("w1", tenant_id="t1", engagement_id="e1")
        self.assertEqual(claimed["intent_id"], high["intent_id"])
        self.assertNotEqual(high["intent_id"], low["intent_id"])

    def test_expired_lease_reclaim_bumps_fence_and_stales_old_owner(self) -> None:
        doc = self._add()
        claimed = self.frontier.claim("w1", tenant_id="t1", engagement_id="e1")
        self.clock.now += 11
        reclaimed = self.frontier.claim("w2", tenant_id="t1", engagement_id="e1")
        self.assertEqual(reclaimed["intent_id"], doc["intent_id"])
        self.assertEqual(reclaimed["fence_token"], 2)
        self.assertEqual(reclaimed["attempts"], 2)
        # Stale owner cannot heartbeat, complete, fail, or release.
        for call in (
            lambda: self.frontier.heartbeat(doc["intent_id"], "w1", claimed["fence_token"]),
            lambda: self.frontier.complete(doc["intent_id"], "w1", claimed["fence_token"]),
            lambda: self.frontier.fail(doc["intent_id"], "w1", claimed["fence_token"], "x"),
            lambda: self.frontier.release(doc["intent_id"], "w1", claimed["fence_token"]),
        ):
            with self.assertRaises(FrontierError) as ctx:
                call()
            self.assertEqual(ctx.exception.code, "STALE_FENCE")
        # State still owned by w2 and untouched by stale calls.
        current = self.frontier.get(doc["intent_id"], tenant_id="t1")
        self.assertEqual(current["lease_owner"], "w2")
        self.assertEqual(current["fence_token"], 2)
        # max_attempts=2 reached; further reclaim is blocked and observable.
        self.clock.now += 11
        self.assertIsNone(self.frontier.claim("w3", tenant_id="t1", engagement_id="e1"))
        summary = self.frontier.summary("t1", "e1")
        self.assertEqual(summary["counts"]["CLAIMED"], 1)
        self.assertTrue(any(item["reason"] == "MAX_ATTEMPTS" for item in summary["blocked"]))

    def test_heartbeat_extends_lease_and_expired_heartbeat_is_stale(self) -> None:
        doc = self._add()
        claimed = self.frontier.claim("w1", tenant_id="t1", engagement_id="e1")
        self.clock.now += 5
        beat = self.frontier.heartbeat(doc["intent_id"], "w1", claimed["fence_token"])
        self.assertGreater(beat["lease_expires_at"], claimed["lease_expires_at"])
        self.clock.now += 11
        with self.assertRaises(FrontierError) as ctx:
            self.frontier.heartbeat(doc["intent_id"], "w1", claimed["fence_token"])
        self.assertEqual(ctx.exception.code, "STALE_FENCE")

    def test_release_returns_to_pending_and_requeues(self) -> None:
        doc = self._add()
        claimed = self.frontier.claim("w1", tenant_id="t1", engagement_id="e1")
        released = self.frontier.release(doc["intent_id"], "w1", claimed["fence_token"])
        self.assertEqual(released["status"], "PENDING")
        self.assertIsNone(released["lease_owner"])
        again = self.frontier.claim("w2", tenant_id="t1", engagement_id="e1")
        self.assertEqual(again["intent_id"], doc["intent_id"])
        self.assertEqual(again["fence_token"], 2)
        self.assertEqual(again["attempts"], 2)

    def test_complete_and_fail_require_current_fence(self) -> None:
        doc = self._add()
        claimed = self.frontier.claim("w1", tenant_id="t1", engagement_id="e1")
        with self.assertRaises(FrontierError) as ctx:
            self.frontier.complete(doc["intent_id"], "w2", claimed["fence_token"])
        self.assertEqual(ctx.exception.code, "STALE_FENCE")
        done = self.frontier.complete(doc["intent_id"], "w1", claimed["fence_token"], result={"ok": True})
        self.assertEqual(done["status"], "COMPLETED")
        self.assertEqual(self.frontier.get(doc["intent_id"], tenant_id="t1")["result"], {"ok": True})
        # A completed intent is terminal.
        with self.assertRaises(FrontierError) as ctx:
            self.frontier.fail(doc["intent_id"], "w1", claimed["fence_token"], "late")
        self.assertEqual(ctx.exception.code, "STALE_FENCE")

    def test_tenant_engagement_isolation(self) -> None:
        t1 = self._add(tenant_id="t1", engagement_id="e1")
        self._add(tenant_id="t2", engagement_id="e1")
        self._add(tenant_id="t1", engagement_id="e2")
        claimed = self.frontier.claim("w", tenant_id="t1", engagement_id="e1")
        self.assertEqual(claimed["intent_id"], t1["intent_id"])
        self.assertIsNone(self.frontier.claim("w", tenant_id="t1", engagement_id="e1"))
        summary = self.frontier.summary("t1", "e1")
        self.assertEqual(summary["total"], 1)
        self.assertIsNone(self.frontier.get(t1["intent_id"], tenant_id="t2"))

    def test_restart_is_store_backed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "frontier.db")
            store = Store(db)
            clock = _Clock()
            f1 = Frontier(store, now_fn=clock, lease_seconds=10)
            doc = f1.add_intent(goal_id="g", tenant_id="t", engagement_id="e", kind="scan", tool="code.scan")
            claimed = f1.claim("w1", tenant_id="t", engagement_id="e")
            store.close()

            store2 = Store(db)
            f2 = Frontier(store2, now_fn=clock, lease_seconds=10)
            persisted = f2.get(doc["intent_id"], tenant_id="t")
            self.assertEqual(persisted["lease_owner"], "w1")
            self.assertEqual(persisted["fence_token"], claimed["fence_token"])
            clock.now += 11
            reclaimed = f2.claim("w2", tenant_id="t", engagement_id="e")
            self.assertEqual(reclaimed["fence_token"], 2)
            store2.close()

    def test_concurrent_claims_return_unique_intents(self) -> None:
        ids = {self._add(kind=f"k{i}", priority=i)["intent_id"] for i in range(12)}
        results: list[str] = []
        lock = threading.Lock()

        def worker(name: str) -> None:
            while True:
                claimed = self.frontier.claim(name, tenant_id="t1", engagement_id="e1")
                if claimed is None:
                    return
                with lock:
                    results.append(claimed["intent_id"])
                self.frontier.complete(claimed["intent_id"], name, claimed["fence_token"])

        threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), 12)
        self.assertEqual(set(results), ids)

    def test_multiprocess_claims_are_atomic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "mp.db")
            store = Store(db)
            frontier = Frontier(store, lease_seconds=60)
            ids = {
                frontier.add_intent(
                    goal_id="g", tenant_id="t", engagement_id="e",
                    kind=f"k{i}", tool="code.scan", priority=i,
                )["intent_id"]
                for i in range(25)
            }
            store.close()
            ctx = multiprocessing.get_context("spawn")
            queue = ctx.Queue()
            procs = [ctx.Process(target=_mp_claim_worker, args=(db, "t", "e", queue)) for _ in range(4)]
            for proc in procs:
                proc.start()
            for proc in procs:
                proc.join(40)
            self.assertTrue(all(proc.exitcode == 0 for proc in procs))
            batches = [queue.get(timeout=5) for _ in procs]
            claimed = [intent_id for batch in batches for intent_id in batch]
            self.assertEqual(len(claimed), 25)
            self.assertEqual(set(claimed), ids)
            verify_store = Store(db)
            try:
                docs = verify_store.list("intents", tenant_id="t", engagement_id="e")
                self.assertTrue(all(doc["attempts"] == 1 and doc["fence_token"] == 1 for doc in docs))
            finally:
                verify_store.close()

    def test_summary_reports_blocked_dependencies(self) -> None:
        first = self._add("first")
        self._add("child", deps=[first["intent_id"]])
        claimed = self.frontier.claim("w1", tenant_id="t1", engagement_id="e1")
        self.frontier.fail(first["intent_id"], "w1", claimed["fence_token"], "boom")
        summary = self.frontier.summary("t1", "e1")
        self.assertEqual(summary["counts"]["FAILED"], 1)
        self.assertEqual(summary["counts"]["PENDING"], 1)
        self.assertTrue(any(item["reason"] == "DEPENDENCY_FAILED" for item in summary["blocked"]))


if __name__ == "__main__":
    unittest.main()
