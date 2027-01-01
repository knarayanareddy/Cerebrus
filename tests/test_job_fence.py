"""Tests for V2-03: job fencing tokens, side-effect idempotency, and outbox dedupe.

Most tests run everywhere with an in-memory fenced job queue that implements
the PostgresStore contract, plus loopback fakes for GitHub and local git:
- migration SQL text and idempotent re-apply, store API contracts,
- worker behaviour on stale attempts, heartbeats, lease loss and publish retries,
- real `run_scan` lease-loss wiring (no action/tool call or output write after loss),
- forge idempotency against a loopback fake GitHub and a local git repo,
- durable outbox consumer receipts, retry/reclaim and the side-effect ledger.

`PgFenceTests` runs the same fencing, side-effect, receipt and 0001->0002 upgrade
checks against a real PostgreSQL server when `tests.pg_support.pg_dsn()` is
available (CI postgres job); those classes skip cleanly locally without
PostgreSQL/psycopg.
"""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from aegis.models import Action, PolicyDecision

from aegis.forge import (
    ForgeError,
    GitHubDraftForge,
    LocalGitForge,
    forge_idempotency_key,
)
from aegis.models import RoE, new_id
from aegis.outbox import DurableOutboxConsumer, EventBus, OutboxRelay, SideEffectLedger
from aegis.pgstore import (
    _MIGRATIONS,
    PostgresStore,
    StaleFenceError,
    split_sql_statements,
)
from aegis.roe import approve_roe, generate_key
from aegis.runner import RunResult, run_scan
from aegis.store import Store
from aegis.worker import JobRunner, RECOVERY_SEMANTICS, WorkerError
from tests.pg_support import pg_dsn
from tests.test_runner import SOURCE_ASSET, SOURCE_ROOT, make_roe


class FencedQueueStore(Store):
    """SQLite Store plus an in-memory job queue with fence tokens.

    Mirrors the PostgresStore contract: claim and reclaim bump fence_token,
    finish_job and fenced writes require the current RUNNING token.
    """

    def __init__(self) -> None:
        super().__init__(":memory:")
        self.jobs: list[dict] = []
        self.finished: list[tuple[str, str, str | None]] = []
        self.renews: list[tuple[str, str, int | None]] = []
        self.reclaim_calls: list[int] = []
        self._fence_local = __import__("threading").local()

    # -- queue -------------------------------------------------------------

    def add_job(self, kind: str, payload: dict, *, engagement_id: str = "eng_lab",
                tenant_id: str = "default", job_id: str | None = None) -> dict:
        job = {
            "job_id": job_id or f"job_{len(self.jobs) + 1}",
            "kind": kind,
            "engagement_id": engagement_id,
            "tenant_id": tenant_id,
            "payload": payload,
            "status": "QUEUED",
            "attempts": 0,
            "worker_id": None,
            "fence_token": 0,
        }
        self.jobs.append(job)
        return dict(job)

    def _job(self, job_id: str) -> dict | None:
        return next((j for j in self.jobs if j["job_id"] == job_id), None)

    def claim_job(self, worker_id: str, lease_seconds: float = 60) -> dict | None:
        for job in self.jobs:
            if job["status"] == "QUEUED":
                job["status"] = "RUNNING"
                job["worker_id"] = worker_id
                job["attempts"] += 1
                job["fence_token"] += 1
                job["lease_seconds"] = lease_seconds
                return dict(job)
        return None

    def renew_job_lease(self, job_id: str, worker_id: str, lease_seconds: float = 60,
                        fence_token: int | None = None) -> bool:
        job = self._job(job_id)
        if job is None or job["status"] != "RUNNING" or job.get("worker_id") != worker_id:
            return False
        if fence_token is not None and job["fence_token"] != fence_token:
            return False
        self.renews.append((job_id, worker_id, fence_token))
        return True

    def reclaim_expired_jobs(self, max_attempts: int = 3) -> dict:
        self.reclaim_calls.append(max_attempts)
        requeued: list[str] = []
        failed: list[str] = []
        for job in self.jobs:
            if job["status"] == "RUNNING" and job.get("expired"):
                job["fence_token"] += 1
                if job["attempts"] < max_attempts:
                    job["status"] = "QUEUED"
                    job["worker_id"] = None
                    job["expired"] = False
                    requeued.append(job["job_id"])
                else:
                    job["status"] = "FAILED"
                    job["error"] = "LEASE_EXPIRED"
                    failed.append(job["job_id"])
        return {"requeued": requeued, "failed": failed}

    def invalidate(self, job_id: str, *, status: str = "QUEUED") -> int:
        """Simulate lease loss or reclaim: bump the token and change state."""
        job = self._job(job_id)
        assert job is not None
        job["fence_token"] += 1
        job["status"] = status
        job["worker_id"] = None if status == "QUEUED" else job.get("worker_id")
        job["expired"] = False
        return job["fence_token"]

    def finish_job(self, job_id: str, status: str, error: str | None = None, *,
                   fence_token: int | None = None) -> None:
        job = self._job(job_id)
        if job is None:
            raise ValueError("JOB_NOT_FOUND")
        if fence_token is not None:
            if job["fence_token"] != fence_token or job["status"] != "RUNNING":
                raise StaleFenceError()
        job["status"] = status
        job["error"] = error
        self.finished.append((job_id, status, error))

    # -- fence guard -------------------------------------------------------

    def _fence_stack(self) -> list[tuple[str, int]]:
        stack = getattr(self._fence_local, "stack", None)
        if stack is None:
            stack = []
            self._fence_local.stack = stack
        return stack

    def _active_fence(self) -> tuple[str, int] | None:
        stack = self._fence_stack()
        return stack[-1] if stack else None

    def _assert_fence(self, fence: tuple[str, int]) -> None:
        job_id, token = fence
        job = self._job(job_id)
        if job is None or job["fence_token"] != token or job["status"] != "RUNNING":
            raise StaleFenceError()

    @contextmanager
    def fenced_job(self, job_id: str, fence_token: int):
        if isinstance(fence_token, bool) or not isinstance(fence_token, int) or fence_token < 0:
            raise ValueError("FENCE_TOKEN_INVALID")
        self._assert_fence((job_id, fence_token))
        stack = self._fence_stack()
        stack.append((job_id, fence_token))
        try:
            yield self
        finally:
            stack.pop()

    def put(self, collection, obj_id, data, *, tenant_id="", engagement_id=""):
        fence = self._active_fence()
        if fence is not None:
            self._assert_fence(fence)
        return super().put(collection, obj_id, data, tenant_id=tenant_id, engagement_id=engagement_id)


def _roe(engagement_id: str = "eng_lab"):
    key = generate_key()
    roe = RoE(engagement_id=engagement_id, assets_include=["repo:local/vulnlab"])
    roe = approve_roe(roe, key, "user_ops")
    return roe, key


class SchemaAndApiTests(unittest.TestCase):
    def test_migration_0002_is_idempotent_and_declares_fence_and_receipts(self) -> None:
        path = Path("migrations/0002_job_fence.sql")
        sql = path.read_text(encoding="utf-8")
        statements = split_sql_statements(sql)
        self.assertGreaterEqual(len(statements), 6)
        for needle in (
            "ADD COLUMN IF NOT EXISTS fence_token",
            "CREATE TABLE IF NOT EXISTS job_side_effects",
            "CREATE TABLE IF NOT EXISTS outbox_deliveries",
            "attempts integer NOT NULL DEFAULT 0",
            "max_attempts integer NOT NULL DEFAULT 3",
            "INSERT INTO schema_migrations (version) VALUES ('0002') ON CONFLICT",
        ):
            self.assertIn(needle, sql)
        versions = [version for version, _ in _MIGRATIONS]
        self.assertEqual(versions[:2], ["0001", "0002"])
        self.assertIn("0003", versions)
        self.assertIn("0004", versions)
        self.assertNotIn("0005", versions)
        self.assertTrue(all(p.is_file() for _, p in _MIGRATIONS))

    def test_store_api_smoke(self) -> None:
        # Behavioural assertions for PostgreSQL live in PgFenceTests below;
        # this only checks that the public store API surface exists.
        self.assertIn("fence_token", PostgresStore._JOB_COLUMNS)
        for name in (
            "fenced_job",
            "claim_job",
            "renew_job_lease",
            "reclaim_expired_jobs",
            "finish_job",
            "begin_side_effect",
            "complete_side_effect",
            "fail_side_effect",
            "get_side_effect",
            "claim_outbox_receipt",
            "finish_outbox_receipt",
            "retry_outbox_receipt",
        ):
            self.assertTrue(callable(getattr(PostgresStore, name, None)), name)
        self.assertEqual(StaleFenceError().code, "STALE_FENCE_TOKEN")
        self.assertIsInstance(StaleFenceError(), ValueError)


class FencedQueueTests(unittest.TestCase):
    def test_claim_and_reclaim_bump_token_and_stale_finish_is_rejected(self) -> None:
        store = FencedQueueStore()
        job = store.add_job("run", {"n": 1})
        claimed = store.claim_job("worker-a")
        self.assertEqual(claimed["fence_token"], 1)
        self.assertEqual(claimed["job_id"], job["job_id"])
        self.assertTrue(store.renew_job_lease(job["job_id"], "worker-a", fence_token=1))
        self.assertFalse(store.renew_job_lease(job["job_id"], "worker-a", fence_token=0))
        self.assertFalse(store.renew_job_lease(job["job_id"], "wrong", fence_token=1))
        self.assertEqual(store.renews[-1], (job["job_id"], "worker-a", 1))

        # Lease expires and the job is reclaimed: token advances, old worker loses.
        store._job(job["job_id"])["expired"] = True
        result = store.reclaim_expired_jobs(max_attempts=3)
        self.assertEqual(result["requeued"], [job["job_id"]])
        self.assertEqual(store._job(job["job_id"])["fence_token"], 2)
        self.assertFalse(store.renew_job_lease(job["job_id"], "worker-a", fence_token=1))
        with self.assertRaises(StaleFenceError):
            store.finish_job(job["job_id"], "DONE", fence_token=1)
        self.assertEqual(store._job(job["job_id"])["status"], "QUEUED")
        self.assertEqual(store.finished, [])

        second = store.claim_job("worker-b")
        self.assertEqual(second["fence_token"], 3)
        with self.assertRaises(StaleFenceError):
            store.finish_job(job["job_id"], "DONE", fence_token=2)
        store.finish_job(job["job_id"], "DONE", fence_token=3)
        self.assertEqual(store._job(job["job_id"])["status"], "DONE")
        self.assertEqual(store.finished, [(job["job_id"], "DONE", None)])

    def test_reclaim_at_max_attempts_bumps_token_and_fails(self) -> None:
        store = FencedQueueStore()
        store.add_job("run", {"n": 1})
        claimed = store.claim_job("worker-a")
        store._job(claimed["job_id"])["expired"] = True
        result = store.reclaim_expired_jobs(max_attempts=1)
        self.assertEqual(result["failed"], [claimed["job_id"]])
        job = store._job(claimed["job_id"])
        self.assertEqual(job["status"], "FAILED")
        self.assertEqual(job["fence_token"], 2)
        with self.assertRaises(StaleFenceError):
            store.finish_job(claimed["job_id"], "DONE", fence_token=1)

    def test_stale_worker_writes_nothing_and_cannot_finish(self) -> None:
        store = FencedQueueStore()
        roe, key = _roe()
        seen: dict = {}

        def fake_scan(*, roe, signing_key, store_path=None, out_dir, source_asset=None,
                      source_root=None, target_url=None, engagement_name="x",
                      tenant_id=None, run_id=None, fail_on="high", control=None,
                      store=None, encrypt_evidence=False, evidence_root=None):
            job_id = seen["job_id"]
            store.invalidate(job_id)
            # This write must fail: the attempt no longer owns the job.
            store.put("findings", "fnd_from_stale", {"finding_id": "fnd_from_stale"})
            return RunResult(run_id=run_id, engagement_id=roe.engagement_id, status="completed",
                             exit_code=0, finding_ids=[])

        job = store.add_job("run", {"roe": roe.to_dict(), "run_id": "run_stale_1"})
        seen["job_id"] = job["job_id"]

        runner = JobRunner(store, signing_key=key, out_root=tempfile.mkdtemp(),
                           run_scan_fn=fake_scan, worker_id="w-stale")
        with contextlib.redirect_stderr(io.StringIO()):
            outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertEqual(outcome["error"], "STALE_FENCE_TOKEN")
        self.assertTrue(outcome.get("stale"))
        state = store._job(job["job_id"])
        self.assertEqual(state["status"], "QUEUED")  # reclaimed attempt owns it, not DONE
        self.assertEqual(store.finished, [])
        self.assertIsNone(store.get("findings", "fnd_from_stale"))
        self.assertNotIn("job.completed", [e["type"] for e in store.events()])
        self.assertNotIn("job.failed", [e["type"] for e in store.events()])

    def test_worker_heartbeat_carries_fence_token(self) -> None:
        store = FencedQueueStore()
        roe, key = _roe()

        def slow_scan(**kwargs):
            time.sleep(0.25)
            return RunResult(run_id="run_hb", engagement_id=roe.engagement_id,
                             status="completed", exit_code=0)

        job = store.add_job("run", {"roe": roe.to_dict(), "run_id": "run_hb"})
        runner = JobRunner(
            store, signing_key=key, out_root=tempfile.mkdtemp(), run_scan_fn=slow_scan,
            lease_seconds=0.15, heartbeat_interval=0.04, worker_id="hb-worker",
        )
        with contextlib.redirect_stderr(io.StringIO()):
            outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        self.assertGreaterEqual(len(store.renews), 1)
        self.assertTrue(all(jid == job["job_id"] and wid == "hb-worker" and tok == 1
                            for jid, wid, tok in store.renews))
        self.assertEqual(store._job(job["job_id"])["status"], "DONE")

    def test_lease_loss_stops_scan_and_returns_stale(self) -> None:
        class LosingLeaseStore(FencedQueueStore):
            def renew_job_lease(self, job_id, worker_id, lease_seconds=60, fence_token=None):
                self.renews.append((job_id, worker_id, fence_token))
                return False

        store = LosingLeaseStore()
        roe, key = _roe()
        calls: list[str] = []

        def scanning_scan(*, roe, signing_key, lease_check=None, out_dir, **kwargs):
            calls.append("start")
            deadline = time.time() + 2.0
            while time.time() < deadline:
                lease_check()  # raises WorkerError(STALE_FENCE_TOKEN) after lease loss
                time.sleep(0.01)
            calls.append("unexpected-end")
            return RunResult(run_id="run_lost", engagement_id=roe.engagement_id,
                             status="completed", exit_code=0)

        job = store.add_job("run", {"roe": roe.to_dict(), "run_id": "run_lost"})
        runner = JobRunner(store, signing_key=key, out_root=tempfile.mkdtemp(),
                           run_scan_fn=scanning_scan, lease_seconds=1.0,
                           heartbeat_interval=0.02, worker_id="lost-worker")
        with contextlib.redirect_stderr(io.StringIO()):
            outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertEqual(outcome["error"], "STALE_FENCE_TOKEN")
        self.assertTrue(outcome.get("stale"))
        self.assertNotIn("unexpected-end", calls)
        self.assertEqual(store.finished, [])
        self.assertEqual(store._job(job["job_id"])["status"], "RUNNING")

    def test_lease_check_raises_stale_when_event_set(self) -> None:
        store = FencedQueueStore()
        roe, key = _roe()
        runner = JobRunner(store, signing_key=key, out_root=tempfile.mkdtemp())
        runner._lease_lost = __import__("threading").Event()
        runner._lease_lost.set()
        with self.assertRaises(WorkerError) as ctx:
            runner._check_lease()
        self.assertEqual(ctx.exception.code, "STALE_FENCE_TOKEN")

    def test_finish_type_error_does_not_retry_unfenced(self) -> None:
        class BoomStore(FencedQueueStore):
            def __init__(self):
                super().__init__()
                self.finish_calls = []

            def finish_job(self, job_id, status, error=None, *, fence_token=None):
                self.finish_calls.append(fence_token)
                if fence_token is not None:
                    raise TypeError("boom")
                return super().finish_job(job_id, status, error)

        store = BoomStore()
        roe, key = _roe()

        def ok_scan(**kwargs):
            return RunResult(run_id="run_boom", engagement_id=roe.engagement_id,
                             status="completed", exit_code=0)

        store.add_job("run", {"roe": roe.to_dict(), "run_id": "run_boom"})
        runner = JobRunner(store, signing_key=key, out_root=tempfile.mkdtemp(),
                           run_scan_fn=ok_scan, worker_id="w-boom")
        with contextlib.redirect_stderr(io.StringIO()):
            outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertTrue(store.finish_calls)
        self.assertTrue(all(token == 1 for token in store.finish_calls))
        self.assertNotIn(None, store.finish_calls)

    def test_legacy_store_without_fence_keyword_still_finishes(self) -> None:
        class LegacyStore(FencedQueueStore):
            def claim_job(self, worker_id):
                job = super().claim_job(worker_id)
                if job is None:
                    return None
                job = dict(job)
                job.pop("fence_token", None)
                return job

            def renew_job_lease(self, job_id, worker_id):
                job = self._job(job_id)
                return job is not None and job["status"] == "RUNNING" and job.get("worker_id") == worker_id

            def finish_job(self, job_id, status, error=None):
                return FencedQueueStore.finish_job(self, job_id, status, error)

            def fenced_job(self, job_id, fence_token):
                raise AssertionError("legacy store without a fence token must not use the guard")

        store = LegacyStore()
        roe, key = _roe()

        def ok_scan(**kwargs):
            return RunResult(run_id="run_legacy", engagement_id=roe.engagement_id,
                             status="completed", exit_code=0)

        job = store.add_job("run", {"roe": roe.to_dict(), "run_id": "run_legacy"})
        runner = JobRunner(store, signing_key=key, out_root=tempfile.mkdtemp(),
                           run_scan_fn=ok_scan, heartbeat_interval=0.02, worker_id="legacy")
        with contextlib.redirect_stderr(io.StringIO()):
            outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        self.assertEqual(store._job(job["job_id"])["status"], "DONE")

    def test_recovery_semantics_defined_for_every_job_kind(self) -> None:
        expected = {"run", "resume", "finding_transition", "approve_action", "remediate", "retest"}
        self.assertEqual(set(RECOVERY_SEMANTICS), expected)
        self.assertTrue(all(isinstance(v, str) and v.strip() for v in RECOVERY_SEMANTICS.values()))


class SideEffectLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.ledger = SideEffectLedger(self.store)

    def test_key_is_deterministic_and_scoped(self) -> None:
        a = SideEffectLedger.key("forge.publish", "github", "o/r", "main", "fnd_1", "rem_1")
        b = SideEffectLedger.key("forge.publish", "github", "o/r", "main", "fnd_1", "rem_1")
        c = SideEffectLedger.key("forge.publish", "github", "o/r", "main", "fnd_2", "rem_1")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertTrue(a.startswith("se_"))
        with self.assertRaises(ValueError):
            SideEffectLedger.key({"not": "scalar"})

    def test_completed_effect_replays_and_never_overwrites(self) -> None:
        key = self.ledger.key("forge.publish", "fnd_1", "rem_1")
        first = self.ledger.begin(key, "forge.publish", request_hash="sha256:aaa")
        self.assertFalse(first["replayed"])
        self.assertEqual(first["status"], "STARTED")
        self.ledger.complete(key, {"pr_number": 7, "draft": True})
        again = self.ledger.begin(key, "forge.publish", request_hash="sha256:aaa")
        self.assertTrue(again["replayed"])
        self.assertEqual(again["status"], "COMPLETED")
        self.assertEqual(again["result"], {"pr_number": 7, "draft": True})
        self.assertEqual(again["attempts"], 1)
        # A second complete does not overwrite the recorded result.
        self.ledger.complete(key, {"pr_number": 99})
        self.assertEqual(self.ledger.get(key)["result"]["pr_number"], 7)
        self.ledger.fail(key, "BOOM")
        self.assertEqual(self.ledger.get(key)["status"], "COMPLETED")

    def test_key_reuse_with_different_kind_or_request_fails_closed(self) -> None:
        key = self.ledger.key("forge.publish", "fnd_1")
        self.ledger.begin(key, "forge.publish", request_hash="sha256:aaa")
        with self.assertRaises(ValueError) as ctx:
            self.ledger.begin(key, "other.kind", request_hash="sha256:aaa")
        self.assertEqual(str(ctx.exception), "IDEMPOTENCY_KEY_REUSED")
        with self.assertRaises(ValueError) as ctx:
            self.ledger.begin(key, "forge.publish", request_hash="sha256:bbb")
        self.assertEqual(str(ctx.exception), "IDEMPOTENCY_KEY_REUSED")

    def test_failed_effect_can_retry_and_complete_unknown_fails(self) -> None:
        key = self.ledger.key("forge.publish", "fnd_2")
        self.ledger.begin(key, "forge.publish")
        self.ledger.fail(key, "GITHUB_API_ERROR")
        record = self.ledger.begin(key, "forge.publish")
        self.assertFalse(record["replayed"])
        self.assertEqual(record["status"], "FAILED")
        self.assertEqual(record["attempts"], 2)
        self.ledger.complete(key, {"pr_number": 8})
        self.assertEqual(self.ledger.get(key)["status"], "COMPLETED")
        with self.assertRaises(ValueError):
            self.ledger.complete("se_missing", {"x": 1})

    def test_postgres_backend_branch(self) -> None:
        class FakePgLedger:
            backend = "postgres"

            def __init__(self) -> None:
                self.rows: dict[str, dict] = {}
                self.completed: list[tuple[str, object]] = []
                self.failed: list[tuple[str, str]] = []

            def begin_side_effect(self, key, kind, *, job_id=None, tenant_id="", engagement_id="", request_hash=""):
                row = self.rows.setdefault(key, {
                    "idempotency_key": key, "kind": kind, "job_id": job_id,
                    "tenant_id": tenant_id, "engagement_id": engagement_id,
                    "request_hash": request_hash, "status": "STARTED",
                    "result": None, "error": None, "attempts": 1,
                })
                return dict(row)

            def complete_side_effect(self, key, result):
                self.completed.append((key, result))
                self.rows[key]["status"] = "COMPLETED"
                self.rows[key]["result"] = result

            def fail_side_effect(self, key, error):
                self.failed.append((key, error))
                self.rows[key]["status"] = "FAILED"

            def get_side_effect(self, key):
                return self.rows.get(key)

        store = FakePgLedger()
        ledger = SideEffectLedger(store)
        self.assertEqual(ledger.backend, "postgres")
        first = ledger.begin("se_1", "forge.publish")
        self.assertFalse(first["replayed"])
        ledger.complete("se_1", {"pr_number": 12})
        second = ledger.begin("se_1", "forge.publish")
        self.assertTrue(second["replayed"])
        self.assertEqual(second["result"], {"pr_number": 12})
        self.assertEqual(store.completed, [("se_1", {"pr_number": 12})])


class _IdempotentGitHubFake:
    """Loopback-style fake GitHub transport with PR lookup and race support."""

    def __init__(self, *, existing: list | None = None, pulls_422_race: bool = False,
                 fail_pulls_once: bool = False, refs_exists: bool = False) -> None:
        self.calls: list[dict] = []
        self.pulls: list[dict] = list(existing or [])
        self.pulls_422_race = pulls_422_race
        self.fail_pulls_once = fail_pulls_once
        self.refs_exists = refs_exists
        self._raced = False

    def __call__(self, method: str, url: str, headers: dict, body: bytes | None):
        payload = json.loads(body.decode("utf-8")) if body else None
        split = urlsplit(url)
        path = split.path
        query = split.query
        self.calls.append({"method": method, "path": path, "query": query, "payload": payload})

        def send(status: int, obj):
            raw = json.dumps(obj).encode("utf-8")
            return status, {}, raw

        if method == "GET" and path.endswith("/pulls"):
            return send(200, self.pulls)
        if method == "GET" and "/git/ref/heads/" in path:
            return send(200, {"object": {"sha": "base_sha_1"}})
        if method == "POST" and path.endswith("/git/refs"):
            if self.refs_exists:
                return send(422, {"message": "Reference already exists"})
            return send(201, {"ref": payload["ref"], "object": {"sha": payload["sha"]}})
        if method == "GET" and "/git/commits/base_sha_1" in path:
            return send(200, {"sha": "base_sha_1", "tree": {"sha": "base_tree_1"}})
        if method == "POST" and path.endswith("/git/blobs"):
            return send(201, {"sha": f"blob_{len(self.calls)}"})
        if method == "POST" and path.endswith("/git/trees"):
            return send(201, {"sha": "new_tree_1"})
        if method == "POST" and path.endswith("/git/commits"):
            return send(201, {"sha": "new_commit_1"})
        if method == "PATCH" and "/git/refs/heads/" in path:
            return send(200, {"ref": path})
        if method == "POST" and path.endswith("/pulls"):
            if self.fail_pulls_once:
                self.fail_pulls_once = False
                return send(500, {"message": "boom"})
            if self.pulls_422_race and not self._raced:
                self._raced = True
                self.pulls.append({
                    "number": 77, "html_url": "https://github.example/owner/repo/pull/77",
                    "draft": True, "head": {"ref": payload["head"], "sha": "new_commit_1"},
                    "base": {"ref": payload["base"]},
                })
                return send(422, {"message": "A pull request already exists"})
            number = 40 + len(self.pulls) + 1
            pr = {
                "number": number,
                "html_url": f"https://github.example/owner/repo/pull/{number}",
                "draft": payload["draft"],
                "head": {"ref": payload["head"], "sha": "new_commit_1"},
                "base": {"ref": payload["base"]},
            }
            self.pulls.append(pr)
            return send(201, pr)
        if method == "DELETE" and "/git/refs/heads/" in path:
            return send(204, {})
        return send(404, {"message": "not found"})


class ForgeIdempotencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.worktree = self.root / "worktree"
        self.worktree.mkdir()
        (self.worktree / "app.py").write_text("fixed content\n", encoding="utf-8")
        self.token = "ghp_test_token_value_1234567890"

    def _github(self, transport: _IdempotentGitHubFake, **kwargs) -> GitHubDraftForge:
        return GitHubDraftForge(
            self.token, "owner/repo", api_base="https://api.github.test",
            http=transport, **kwargs,
        )

    def test_github_retry_returns_same_draft_pr_without_second_side_effect(self) -> None:
        transport = _IdempotentGitHubFake()
        forge = self._github(transport)
        first = forge.create_draft_pr(
            remediation_id="rem_1", worktree_dir=self.worktree, files=["app.py"],
            title="Fix issue", body="b",
        )
        self.assertEqual(first["pr_number"], 41)
        self.assertFalse(first.get("replayed", False))
        second = forge.create_draft_pr(
            remediation_id="rem_1", worktree_dir=self.worktree, files=["app.py"],
            title="Fix issue", body="b",
        )
        self.assertTrue(second["replayed"])
        self.assertEqual(second["pr_number"], first["pr_number"])
        self.assertEqual(second["branch"], first["branch"])
        self.assertTrue(second["draft"])
        self.assertFalse(second["merged"])
        self.assertEqual(len([c for c in transport.calls if c["method"] == "POST" and c["path"].endswith("/pulls")]), 1)
        self.assertEqual(len([c for c in transport.calls if c["path"].endswith("/git/blobs")]), 1)
        self.assertTrue(any(c["method"] == "GET" and c["path"].endswith("/pulls") for c in transport.calls))

    def test_github_existing_non_draft_pr_is_refused_without_writes(self) -> None:
        transport = _IdempotentGitHubFake(existing=[{
            "number": 9, "html_url": "https://github.example/owner/repo/pull/9",
            "draft": False, "head": {"ref": "aegis/fix-rem_1"}, "base": {"ref": "main"},
        }])
        forge = self._github(transport)
        with self.assertRaises(ForgeError) as ctx:
            forge.create_draft_pr(
                remediation_id="rem_1", worktree_dir=self.worktree, files=["app.py"],
                title="t", body="b",
            )
        self.assertEqual(ctx.exception.code, "NOT_DRAFT")
        writes = [c for c in transport.calls if c["method"] != "GET"]
        self.assertEqual(writes, [])

    def test_github_closed_draft_pr_is_not_replayed(self) -> None:
        transport = _IdempotentGitHubFake(existing=[{
            "number": 12, "html_url": "https://github.example/owner/repo/pull/12",
            "draft": True, "state": "closed",
            "head": {"ref": "aegis/fix-rem_closed", "sha": "old"}, "base": {"ref": "main"},
        }])
        forge = self._github(transport)
        with self.assertRaises(ForgeError) as ctx:
            forge.create_draft_pr(
                remediation_id="rem_closed", worktree_dir=self.worktree, files=["app.py"],
                title="t", body="b",
            )
        self.assertEqual(ctx.exception.code, "PR_CLOSED")
        self.assertEqual([c for c in transport.calls if c["method"] != "GET"], [])

    def test_github_reused_branch_failure_does_not_delete_branch(self) -> None:
        transport = _IdempotentGitHubFake(refs_exists=True, fail_pulls_once=True)
        forge = self._github(transport)
        with self.assertRaises(ForgeError):
            forge.create_draft_pr(
                remediation_id="rem_reuse_fail", worktree_dir=self.worktree, files=["app.py"],
                title="t", body="b",
            )
        self.assertFalse(any(c["method"] == "DELETE" for c in transport.calls))

    def test_github_partial_attempt_existing_branch_is_reused(self) -> None:
        transport = _IdempotentGitHubFake(refs_exists=True)
        forge = self._github(transport)
        result = forge.create_draft_pr(
            remediation_id="rem_2", worktree_dir=self.worktree, files=["app.py"],
            title="t", body="b",
        )
        self.assertEqual(result["pr_number"], 41)
        self.assertEqual(len(transport.pulls), 1)

    def test_github_race_on_pull_create_returns_existing_draft(self) -> None:
        transport = _IdempotentGitHubFake(pulls_422_race=True)
        forge = self._github(transport)
        result = forge.create_draft_pr(
            remediation_id="rem_3", worktree_dir=self.worktree, files=["app.py"],
            title="t", body="b",
        )
        self.assertTrue(result["replayed"])
        self.assertEqual(result["pr_number"], 77)
        self.assertFalse(any(c["method"] == "DELETE" for c in transport.calls))
        self.assertEqual(len(transport.pulls), 1)

    def test_github_failed_pull_create_cleans_up_and_retry_succeeds(self) -> None:
        transport = _IdempotentGitHubFake(fail_pulls_once=True)
        forge = self._github(transport)
        with self.assertRaises(ForgeError):
            forge.create_draft_pr(
                remediation_id="rem_4", worktree_dir=self.worktree, files=["app.py"],
                title="t", body="b",
            )
        self.assertTrue(any(c["method"] == "DELETE" for c in transport.calls))
        self.assertEqual(transport.pulls, [])
        result = forge.create_draft_pr(
            remediation_id="rem_4", worktree_dir=self.worktree, files=["app.py"],
            title="t", body="b",
        )
        self.assertEqual(result["pr_number"], 41)
        self.assertFalse(any(c["url"].endswith("/merge") for c in transport.calls if "url" in c))

    def test_local_forge_retry_returns_same_commit_without_new_branch(self) -> None:
        forge = LocalGitForge(self.root, out_dir=self.root / "out")
        first = forge.create_draft_pr(
            remediation_id="rem_local_1", worktree_dir=self.worktree,
            files=["app.py"], branch_name="aegis/fix-rem_local_1",
            title="t", body="b",
        )
        head_after_first = subprocess.check_output(
            ["git", "-C", str(self.worktree), "rev-parse", "HEAD"], text=True
        ).strip()
        second = forge.create_draft_pr(
            remediation_id="rem_local_1", worktree_dir=self.worktree,
            files=["app.py"], branch_name="aegis/fix-rem_local_1",
            title="t", body="b",
        )
        self.assertTrue(second["replayed"])
        self.assertEqual(second["commit"], first["commit"])
        self.assertEqual(second["branch"], first["branch"])
        self.assertEqual(second["commit"], head_after_first)
        self.assertFalse(second["merged"])
        self.assertFalse(second["pushed"])
        # Still a single commit on the fix branch.
        count = subprocess.check_output(
            ["git", "-C", str(self.worktree), "rev-list", "--count", "HEAD"], text=True
        ).strip()
        self.assertEqual(count, "1")

    def test_local_forge_refuses_replay_when_files_differ(self) -> None:
        forge = LocalGitForge(self.root, out_dir=self.root / "out")
        forge.create_draft_pr(
            remediation_id="rem_local_2", worktree_dir=self.worktree,
            files=["app.py"], branch_name="aegis/fix-rem_local_2",
            title="t", body="b",
        )
        (self.worktree / "other.py").write_text("other\n", encoding="utf-8")
        with self.assertRaises(ForgeError) as ctx:
            forge.create_draft_pr(
                remediation_id="rem_local_2", worktree_dir=self.worktree,
                files=["other.py"], branch_name="aegis/fix-rem_local_2",
                title="t", body="b",
            )
        self.assertEqual(ctx.exception.code, "BRANCH_EXISTS")

    def test_forge_idempotency_key_is_stable(self) -> None:
        a = forge_idempotency_key("eng_1", "run_1", "fnd_1", "rem_1")
        b = forge_idempotency_key("eng_1", "run_1", "fnd_1", "rem_1")
        c = forge_idempotency_key("eng_1", "run_2", "fnd_1", "rem_1")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertTrue(a.startswith("pr_"))


class DurableOutboxConsumerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)

    def _event(self) -> dict:
        event_id = new_id("evt")
        event = {"event_id": event_id, "type": "run.created",
                 "engagement_id": "eng_1", "payload": {"x": 1}}
        self.store.append_event(event)
        return event

    def test_duplicate_delivery_runs_handler_once(self) -> None:
        event = self._event()
        calls: list[str] = []

        def handler(ev: dict) -> dict:
            calls.append(ev["event_id"])
            return {"consumed": ev["event_id"], "count": 1}

        consumer = DurableOutboxConsumer(self.store, "notifier", handler)
        self.assertEqual(consumer.backend, "documents")
        first = consumer.process(event)
        second = consumer.process(event)
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(first["result"], {"consumed": event["event_id"], "count": 1})
        self.assertEqual(second["result"], first["result"])
        self.assertEqual(calls, [event["event_id"]])
        receipts = self.store.list("outbox_receipts")
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]["status"], "DONE")

    def test_event_bus_pump_isolates_durable_consumer_failure(self) -> None:
        event = self._event()
        bus = EventBus()
        seen: list[str] = []

        def failing(ev: dict) -> dict:
            seen.append("failing:" + ev["event_id"])
            raise RuntimeError("boom")

        def healthy(ev: dict) -> dict:
            seen.append("healthy:" + ev["event_id"])
            return {"ok": True}

        bus.subscribe_durable(self.store, "failing", failing, max_attempts=3)
        bus.subscribe_durable(self.store, "healthy", healthy, max_attempts=3)
        relay = OutboxRelay(self.store)
        outcome = bus.pump(relay)
        self.assertEqual(outcome["published"], 0)
        self.assertEqual(outcome["failed"], 1)
        self.assertEqual(len(relay.pending()), 1)
        # Both durable consumers saw the event even though the first raised,
        # and the healthy consumer's receipt is DONE (no duplicate rerun later).
        self.assertEqual(seen, ["failing:" + event["event_id"], "healthy:" + event["event_id"]])
        receipt = self.store.get("outbox_receipts", f"healthy:{event['event_id']}")
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt["status"], "DONE")

    def test_handler_failure_exhausted_receipt_does_not_rerun(self) -> None:
        event = self._event()
        calls: list[str] = []

        def handler(ev: dict) -> dict:
            calls.append(ev["event_id"])
            raise RuntimeError("boom")

        # With max_attempts=1 the first failure exhausts the automatic bound;
        # a duplicate delivery must not re-run the handler until an operator
        # calls retry() (covered in test_exhausted_receipt_requires_operator_retry).
        consumer = DurableOutboxConsumer(self.store, "notifier", handler, max_attempts=1)
        with self.assertRaises(RuntimeError):
            consumer.process(event)
        second = consumer.process(event)
        self.assertTrue(second["duplicate"])
        self.assertEqual(second["status"], "FAILED")
        self.assertIsNone(second["result"])
        self.assertEqual(calls, [event["event_id"]])

    def test_failed_receipt_auto_retries_within_max_attempts(self) -> None:
        event = self._event()
        calls: list[str] = []
        state = {"fail": True}

        def handler(ev: dict) -> dict:
            calls.append(ev["event_id"])
            if state["fail"]:
                raise RuntimeError("transient")
            return {"ok": True}

        consumer = DurableOutboxConsumer(self.store, "retryable", handler, max_attempts=3)
        with self.assertRaises(RuntimeError):
            consumer.process(event)
        state["fail"] = False
        second = consumer.process(event)
        self.assertFalse(second["duplicate"])
        self.assertEqual(second["status"], "DONE")
        third = consumer.process(event)
        self.assertTrue(third["duplicate"])
        self.assertEqual(third["status"], "DONE")
        self.assertEqual(len(calls), 2)

    def test_exhausted_receipt_requires_operator_retry(self) -> None:
        event = self._event()
        calls: list[str] = []
        state = {"fail": True}

        def handler(ev: dict) -> dict:
            calls.append(ev["event_id"])
            if state["fail"]:
                raise RuntimeError("permanent")
            return {"ok": True}

        consumer = DurableOutboxConsumer(self.store, "exhausted", handler, max_attempts=1)
        with self.assertRaises(RuntimeError):
            consumer.process(event)
        duplicate = consumer.process(event)
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(duplicate["status"], "FAILED")
        self.assertEqual(len(calls), 1)
        state["fail"] = False
        self.assertTrue(consumer.retry(event["event_id"]))
        recovered = consumer.process(event)
        self.assertFalse(recovered["duplicate"])
        self.assertEqual(recovered["status"], "DONE")
        self.assertEqual(len(calls), 2)
        with self.assertRaises(ValueError) as done_ctx:
            consumer.retry(event["event_id"])
        self.assertEqual(str(done_ctx.exception), "RECEIPT_ALREADY_DONE")
        with self.assertRaises(ValueError) as missing_ctx:
            consumer.retry("evt_missing")
        self.assertEqual(str(missing_ctx.exception), "RECEIPT_NOT_FOUND")

    def test_stale_started_receipt_is_reclaimed_after_crash(self) -> None:
        event = self._event()
        event_id = event["event_id"]
        stale_receipt = {
            "consumer": "crashy", "event_id": event_id, "status": "STARTED",
            "result": None, "error": None, "attempts": 1, "max_attempts": 3,
            "claimed_at": time.time() - 1000.0, "processed_at": None,
        }
        self.store.put("outbox_receipts", f"crashy:{event_id}", stale_receipt)
        calls: list[str] = []
        consumer = DurableOutboxConsumer(
            self.store, "crashy", lambda ev: calls.append(ev["event_id"]) or {"ok": 1},
            lease_seconds=10.0,
        )
        recovered = consumer.process(event)
        self.assertFalse(recovered["duplicate"])
        self.assertEqual(recovered["status"], "DONE")
        self.assertEqual(calls, [event_id])
        receipt = self.store.get("outbox_receipts", f"crashy:{event_id}")
        self.assertEqual(receipt["attempts"], 2)

    def test_event_bus_pump_wires_durable_consumer_and_recovers(self) -> None:
        event = self._event()
        bus = EventBus()
        state = {"fail": True}
        calls: list[str] = []

        def handler(ev: dict) -> dict:
            calls.append(ev["event_id"])
            if state["fail"]:
                raise RuntimeError("boom")
            return {"ok": True}

        consumer = bus.subscribe_durable(self.store, "projector", handler, max_attempts=3)
        self.assertEqual(bus.durable_consumer_count, 1)
        with self.assertRaises(ValueError):
            bus.subscribe_durable(self.store, "projector", handler)
        relay = OutboxRelay(self.store)
        first = bus.pump(relay)
        self.assertEqual(first["published"], 0)
        self.assertEqual(first["failed"], 1)
        self.assertEqual(len(relay.pending()), 1)
        state["fail"] = False
        second = bus.pump(relay)
        self.assertEqual(second["published"], 1)
        self.assertEqual(second["failed"], 0)
        self.assertEqual(relay.pending(), [])
        self.assertEqual(len(calls), 2)
        # Duplicate delivery after DONE never reruns the handler.
        duplicate = consumer.process(event)
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(duplicate["status"], "DONE")
        self.assertEqual(len(calls), 2)

    def test_invalid_names_and_events_rejected(self) -> None:
        with self.assertRaises(ValueError):
            DurableOutboxConsumer(self.store, "bad name!", lambda ev: None)
        with self.assertRaises(TypeError):
            DurableOutboxConsumer(self.store, "ok", "not callable")
        consumer = DurableOutboxConsumer(self.store, "ok", lambda ev: None)
        with self.assertRaises(ValueError):
            consumer.process({"event_id": "../escape"})
        with self.assertRaises(ValueError):
            consumer.process({"payload": {}})

    def test_postgres_backend_branch_claims_before_handler(self) -> None:
        class FakePgReceipts:
            backend = "postgres"

            def __init__(self) -> None:
                self.rows: dict[tuple[str, str], dict] = {}
                self.finished: list[tuple[str, str, str]] = []

            def claim_outbox_receipt(self, consumer, event_id):
                key = (consumer, event_id)
                if key in self.rows:
                    return False, dict(self.rows[key])
                self.rows[key] = {"consumer": consumer, "event_id": event_id,
                                  "status": "STARTED", "result": None}
                return True, dict(self.rows[key])

            def finish_outbox_receipt(self, consumer, event_id, *, status="DONE", result=None, error=None):
                self.finished.append((consumer, event_id, status))
                self.rows[(consumer, event_id)] = {
                    "consumer": consumer, "event_id": event_id,
                    "status": status, "result": result, "error": error,
                }

        store = FakePgReceipts()
        calls: list[str] = []

        def handler(ev: dict) -> dict:
            calls.append(ev["event_id"])
            return {"done": True}

        consumer = DurableOutboxConsumer(store, "notifier", handler)
        self.assertEqual(consumer.backend, "postgres")
        event = {"event_id": "evt_pg_1", "type": "run.created"}
        first = consumer.process(event)
        second = consumer.process(event)
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        self.assertTrue(second["result"]["done"])
        self.assertEqual(calls, ["evt_pg_1"])
        self.assertEqual(store.finished, [("notifier", "evt_pg_1", "DONE")])


class WorkerRemediationIdempotencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = FencedQueueStore()

    def test_repeated_publish_job_replays_recorded_publication(self) -> None:
        roe, key = _roe()
        worktree = self.tmp.name
        publish_calls: list[dict] = []

        class FakeFindings:
            def transition(self, *args, **kwargs):
                raise AssertionError("not used")

        class FakeRemediation:
            forge = None

            def generate(self, finding_id, **kwargs):
                return {
                    "remediation_id": "rem_same", "finding_id": finding_id,
                    "status": "VERIFIED", "files_changed": ["app.py"],
                    "patch_sha256": "sha256:stable", "worktree_dir": worktree,
                }

            def publish(self, finding_id, **kwargs):
                publish_calls.append({"finding_id": finding_id, **kwargs})
                return {"provider": "local", "draft": True, "branch": "aegis/fix-rem_same",
                        "commit": "abc123", "merged": False}

        self.store.put("roes", roe.engagement_id, roe.to_dict(),
                       tenant_id="default", engagement_id=roe.engagement_id)
        self.store.put("findings", "fnd_1", {
            "finding_id": "fnd_1", "engagement_id": roe.engagement_id,
            "tenant_id": "default", "status": "RETEST_REQUIRED",
        }, tenant_id="default", engagement_id=roe.engagement_id)
        payload = {
            "finding_id": "fnd_1", "source_asset": "repo:local/vulnlab",
            "source_root": "/tmp/vulnlab", "publish": True, "provider": "local",
            "base_branch": "main", "actor": "user:alice",
        }
        runner = JobRunner(
            self.store, signing_key=key, out_root=self.tmp.name,
            finding_service_factory=lambda: FakeFindings(),
            remediation_worker_factory=lambda **kw: FakeRemediation(),
        )
        self.store.add_job("remediate", dict(payload), engagement_id=roe.engagement_id)
        with contextlib.redirect_stderr(io.StringIO()):
            first = runner.run_once()
        self.assertEqual(first["status"], "DONE", first)
        self.assertEqual(first["result"]["status"], "PUBLISHED")
        self.assertNotIn("replayed", first["result"])
        self.assertEqual(len(publish_calls), 1)

        # A retried/duplicate job with the same remediation returns the stored PR.
        self.store.add_job("remediate", dict(payload), engagement_id=roe.engagement_id)
        with contextlib.redirect_stderr(io.StringIO()):
            second = runner.run_once()
        self.assertEqual(second["status"], "DONE", second)
        self.assertEqual(second["result"]["status"], "PUBLISHED")
        self.assertTrue(second["result"].get("replayed"))
        self.assertEqual(second["result"]["publication"], first["result"]["publication"])
        self.assertEqual(len(publish_calls), 1)
        ledger = SideEffectLedger(self.store)
        self.assertEqual(ledger.backend, "documents")
        records = [d for d in self.store.list("side_effects") if d.get("kind") == "forge.publish"]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["status"], "COMPLETED")

    def test_failed_publish_is_retried_not_replayed(self) -> None:
        roe, key = _roe()
        worktree = self.tmp.name
        attempts = {"publish": 0, "patch": "sha256:one"}

        class FakeFindings:
            pass

        class FakeRemediation:
            forge = None

            def generate(self, finding_id, **kwargs):
                return {
                    "remediation_id": "rem_flaky", "finding_id": finding_id,
                    "status": "VERIFIED", "files_changed": ["app.py"],
                    "patch_sha256": attempts["patch"], "worktree_dir": worktree,
                }

            def publish(self, finding_id, **kwargs):
                attempts["publish"] += 1
                if attempts["publish"] == 1:
                    exc = RuntimeError("temporary")
                    exc.code = "PUBLISH_FAILED"
                    raise exc
                return {"provider": "local", "draft": True, "branch": "aegis/fix-rem_flaky",
                        "commit": "def456", "merged": False}

        self.store.put("roes", roe.engagement_id, roe.to_dict(),
                       tenant_id="default", engagement_id=roe.engagement_id)
        payload = {
            "finding_id": "fnd_2", "source_asset": "repo:local/vulnlab",
            "source_root": "/tmp/vulnlab", "publish": True, "provider": "local",
            "base_branch": "main", "actor": "user:alice",
        }
        runner = JobRunner(
            self.store, signing_key=key, out_root=self.tmp.name,
            finding_service_factory=lambda: FakeFindings(),
            remediation_worker_factory=lambda **kw: FakeRemediation(),
        )
        self.store.add_job("remediate", dict(payload), engagement_id=roe.engagement_id)
        with contextlib.redirect_stderr(io.StringIO()):
            first = runner.run_once()
        self.assertEqual(first["status"], "FAILED")
        self.assertEqual(first["error"], "PUBLISH_FAILED")
        self.assertEqual(attempts["publish"], 1)

        # Retry with the same key and request hash runs publish again.
        self.store.add_job("remediate", dict(payload), engagement_id=roe.engagement_id)
        with contextlib.redirect_stderr(io.StringIO()):
            second = runner.run_once()
        self.assertEqual(second["status"], "DONE", second)
        self.assertEqual(attempts["publish"], 2)
        self.assertNotIn("replayed", second["result"])

    def test_reused_idempotency_key_with_new_patch_fails_closed(self) -> None:
        roe, key = _roe()
        worktree = self.tmp.name
        publish_calls: list[int] = []
        state = {"patch": "sha256:first"}

        class FakeFindings:
            pass

        class FakeRemediation:
            forge = None

            def generate(self, finding_id, **kwargs):
                return {
                    "remediation_id": "rem_key", "finding_id": finding_id,
                    "status": "VERIFIED", "files_changed": ["app.py"],
                    "patch_sha256": state["patch"], "worktree_dir": worktree,
                }

            def publish(self, finding_id, **kwargs):
                publish_calls.append(1)
                return {"provider": "local", "draft": True, "branch": "aegis/fix-rem_key",
                        "commit": "aaa", "merged": False}

        self.store.put("roes", roe.engagement_id, roe.to_dict(),
                       tenant_id="default", engagement_id=roe.engagement_id)
        payload = {
            "finding_id": "fnd_3", "source_asset": "repo:local/vulnlab",
            "source_root": "/tmp/vulnlab", "publish": True, "provider": "local",
            "base_branch": "main", "actor": "user:alice",
        }
        runner = JobRunner(
            self.store, signing_key=key, out_root=self.tmp.name,
            finding_service_factory=lambda: FakeFindings(),
            remediation_worker_factory=lambda **kw: FakeRemediation(),
        )
        self.store.add_job("remediate", dict(payload), engagement_id=roe.engagement_id)
        with contextlib.redirect_stderr(io.StringIO()):
            first = runner.run_once()
        self.assertEqual(first["status"], "DONE", first)
        state["patch"] = "sha256:different"
        self.store.add_job("remediate", dict(payload), engagement_id=roe.engagement_id)
        with contextlib.redirect_stderr(io.StringIO()):
            second = runner.run_once()
        self.assertEqual(second["status"], "FAILED")
        self.assertEqual(second["error"], "IDEMPOTENCY_KEY_REUSED")
        self.assertEqual(len(publish_calls), 1)


class RealRunnerLeaseLossTests(unittest.TestCase):
    """Regression tests: the real shipped scan loop/agent path honours lease_check."""

    ENG = "eng_lease_real"

    def _roe(self, key):
        return make_roe(
            key, engagement_id=self.ENG, include=[SOURCE_ASSET],
            allowed_tools=["source.list", "source.read", "code.scan"],
        )

    def test_real_run_scan_lease_loss_before_first_action_stops_all_work(self) -> None:
        key = generate_key()
        roe = self._roe(key)
        store = Store(":memory:")
        self.addCleanup(store.close)
        calls: list[int] = []

        def lease() -> None:
            calls.append(1)
            if len(calls) >= 2:
                raise WorkerError("STALE_FENCE_TOKEN", "job attempt lost its lease")

        with tempfile.TemporaryDirectory() as out:
            result = run_scan(
                roe=roe, signing_key=key, store_path=None, out_dir=out,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                fail_on="critical", store=store, lease_check=lease,
            )
            self.assertEqual(result.status, "FAILED")
            self.assertEqual(result.exit_code, 1)
            self.assertEqual(result.error, "STALE_FENCE_TOKEN")
            self.assertEqual(store.list("actions", engagement_id=self.ENG), [])
            for name in ("run-manifest.json", "findings.json", "findings.sarif", "report.md"):
                self.assertFalse((Path(out) / name).exists(), name)

    def test_real_run_scan_lease_loss_mid_run_blocks_further_actions(self) -> None:
        key = generate_key()
        roe = self._roe(key)
        store = Store(":memory:")
        self.addCleanup(store.close)
        flipped: list[str] = []

        def lease() -> None:
            actions = store.list("actions", engagement_id=self.ENG)
            if actions:
                if not flipped:
                    flipped.append(str(actions[0].get("tool")))
                raise WorkerError("STALE_FENCE_TOKEN", "job attempt lost its lease")

        with tempfile.TemporaryDirectory() as out:
            result = run_scan(
                roe=roe, signing_key=key, store_path=None, out_dir=out,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                fail_on="critical", store=store, lease_check=lease,
            )
            actions = store.list("actions", engagement_id=self.ENG)
            self.assertEqual(result.status, "FAILED")
            self.assertEqual(result.error, "STALE_FENCE_TOKEN")
            # The first action runs; the next lease check fires before a second
            # action can reach the broker/tool.
            self.assertEqual(flipped, ["source.list"])
            self.assertEqual([a.get("tool") for a in actions], ["source.list"])
            for name in ("run-manifest.json", "report.md"):
                self.assertFalse((Path(out) / name).exists(), name)

    def test_real_run_scan_lease_loss_before_finalize_writes_no_outputs(self) -> None:
        key = generate_key()
        roe = self._roe(key)
        store = Store(":memory:")
        self.addCleanup(store.close)

        def lease() -> None:
            objectives = store.list("objectives", engagement_id=self.ENG)
            # Fires first at _finalize: every agent role is DONE/SKIPPED while the
            # report objective is still PENDING (before any output is written).
            non_report = [obj for obj in objectives if obj.get("role") != "report"]
            has_report = any(obj.get("role") == "report" for obj in objectives)
            if non_report and has_report and all(obj.get("status") in ("DONE", "SKIPPED") for obj in non_report):
                raise WorkerError("STALE_FENCE_TOKEN", "job attempt lost its lease")

        with tempfile.TemporaryDirectory() as out:
            result = run_scan(
                roe=roe, signing_key=key, store_path=None, out_dir=out,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                fail_on="critical", store=store, lease_check=lease,
            )
            self.assertEqual(result.status, "FAILED")
            self.assertEqual(result.error, "STALE_FENCE_TOKEN")
            self.assertTrue(store.list("actions", engagement_id=self.ENG))
            for name in ("run-manifest.json", "findings.json", "findings.sarif", "report.md"):
                self.assertFalse((Path(out) / name).exists(), name)
            self.assertFalse((Path(out) / "evidence-bundle").exists())

    def test_real_run_scan_lease_loss_during_output_staging_preserves_existing_outputs(self) -> None:
        key = generate_key()
        roe = self._roe(key)
        store = Store(":memory:")
        self.addCleanup(store.close)
        lost: list[str] = []

        with tempfile.TemporaryDirectory() as out:
            out_path = Path(out)
            existing = {
                "report.md": b"prior report\n",
                "findings.json": b'{"prior": true}\n',
                "run-manifest.json": b'{"prior": "manifest"}\n',
            }
            for name, data in existing.items():
                (out_path / name).write_bytes(data)
            (out_path / "evidence-bundle").mkdir()
            (out_path / "evidence-bundle" / "keep.txt").write_text("old bundle\n", encoding="utf-8")

            def lease() -> None:
                if lost:
                    raise WorkerError("STALE_FENCE_TOKEN", "job attempt lost its lease")
                staged = [p for p in out_path.glob(".staging-*") if p.is_dir()]
                if staged and any((p / "evidence-bundle").exists() for p in staged):
                    # Fires at the lease check after staging and bundle export,
                    # immediately before publication (after the _finalize entry check).
                    lost.append("publication")
                    raise WorkerError("STALE_FENCE_TOKEN", "job attempt lost its lease")

            result = run_scan(
                roe=roe, signing_key=key, store_path=None, out_dir=out,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                fail_on="critical", store=store, lease_check=lease,
            )
            self.assertEqual(result.status, "FAILED")
            self.assertEqual(result.exit_code, 1)
            self.assertEqual(result.error, "STALE_FENCE_TOKEN")
            self.assertEqual(lost, ["publication"])
            for name, data in existing.items():
                self.assertEqual((out_path / name).read_bytes(), data, name)
            self.assertEqual(
                (out_path / "evidence-bundle" / "keep.txt").read_text(encoding="utf-8"),
                "old bundle\n",
            )
            self.assertEqual(list(out_path.glob(".staging-*")), [])

    def test_worker_real_run_scan_lease_loss_returns_stale_without_events(self) -> None:
        holder: dict[str, JobRunner | None] = {"runner": None}

        class FlipStore(FencedQueueStore):
            def put(self, collection, obj_id, data, *, tenant_id="", engagement_id=""):
                result = super().put(collection, obj_id, data, tenant_id=tenant_id, engagement_id=engagement_id)
                if collection == "actions" and holder["runner"] is not None:
                    runner = holder["runner"]
                    assert runner is not None
                    if runner._lease_lost is not None:
                        runner._lease_lost.set()
                return result

        store = FlipStore()
        key = generate_key()
        roe = self._roe(key)
        store.add_job(
            "run",
            {"roe": roe.to_dict(), "run_id": "run_real_lease",
             "source_asset": SOURCE_ASSET, "source_root": str(SOURCE_ROOT)},
            engagement_id=self.ENG,
        )
        with tempfile.TemporaryDirectory() as out_root:
            runner = JobRunner(
                store, signing_key=key, out_root=out_root, worker_id="lease-worker",
                heartbeat_interval=60.0,
            )
            holder["runner"] = runner
            with contextlib.redirect_stderr(io.StringIO()):
                outcome = runner.run_once()
            self.assertEqual(outcome["status"], "FAILED", outcome)
            self.assertEqual(outcome["error"], "STALE_FENCE_TOKEN", outcome)
            self.assertTrue(outcome.get("stale"))
            self.assertEqual(len(store.list("actions", engagement_id=self.ENG)), 1)
            self.assertFalse((Path(out_root) / "run_real_lease" / "run-manifest.json").exists())
            event_types = [event["type"] for event in store.events()]
            self.assertNotIn("job.completed", event_types)
            self.assertNotIn("job.failed", event_types)

    def test_worker_classifies_stale_run_result(self) -> None:
        store = FencedQueueStore()
        key = generate_key()
        roe = self._roe(key)

        def stale_scan(**kwargs):
            return RunResult(run_id="run_stale_result", engagement_id=self.ENG,
                             status="failed", exit_code=1, error="STALE_FENCE_TOKEN")

        store.add_job("run", {"roe": roe.to_dict(), "run_id": "run_stale_result"},
                      engagement_id=self.ENG)
        runner = JobRunner(
            store, signing_key=key, out_root=tempfile.mkdtemp(),
            run_scan_fn=stale_scan, worker_id="classify-worker",
        )
        with contextlib.redirect_stderr(io.StringIO()):
            outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED", outcome)
        self.assertEqual(outcome["error"], "STALE_FENCE_TOKEN", outcome)
        self.assertTrue(outcome.get("stale"))
        self.assertEqual(store.finished, [])
        event_types = [event["type"] for event in store.events()]
        self.assertNotIn("job.failed", event_types)


class PgFenceTests(unittest.TestCase):
    """Real PostgreSQL tests for V2-03 fencing, side effects and receipts."""

    dsn: str | None = None

    @classmethod
    def setUpClass(cls):
        cls.dsn = pg_dsn()
        if cls.dsn is None:
            raise unittest.SkipTest("PostgreSQL test server unavailable")

    def setUp(self) -> None:
        self.store = PostgresStore(self.dsn)
        self.addCleanup(self.store.close)
        while True:
            job = self.store.claim_job("fence-test-cleanup", lease_seconds=60)
            if job is None:
                break
            self.store.finish_job(job["job_id"], "CANCELLED", "test cleanup")

    @staticmethod
    def _action(action_id: str, engagement_id: str):
        return Action(
            id=action_id, tenant_id="default", engagement_id=engagement_id,
            objective_id="obj_1", intent_id="int_1", tool="code.scan",
            parameters={"asset": "repo:local/vulnlab"}, actor="agent:code_auditor",
        )

    @staticmethod
    def _decision() -> PolicyDecision:
        return PolicyDecision(
            decision="ALLOW", reason_codes=["R0_ALLOWED"],
            action_hash="sha256:" + "a" * 64, roe_revision=1,
            decided_at="2026-12-29T12:00:00Z", detail={"tool_version": "1.0"},
        )

    def _expire_and_reclaim(self, job_id: str, max_attempts: int = 2) -> dict:
        with self.store._conn.transaction():
            self.store._conn.execute(
                "UPDATE jobs SET lease_expires_at = now() - interval '5 seconds' WHERE job_id = %s",
                (job_id,),
            )
        return self.store.reclaim_expired_jobs(max_attempts=max_attempts)

    def test_claim_reclaim_and_stale_finish_rejected(self) -> None:
        job = self.store.enqueue_job("run", {"n": "pg-fence-1"})
        job_id = job["job_id"]
        claimed = self.store.claim_job("worker-a", lease_seconds=60)
        self.assertEqual(claimed["job_id"], job_id)
        token = claimed["fence_token"]
        self.assertEqual(token, 1)
        self.assertTrue(self.store.renew_job_lease(job_id, "worker-a", fence_token=token))
        self.assertFalse(self.store.renew_job_lease(job_id, "worker-a", fence_token=token - 1))
        result = self._expire_and_reclaim(job_id)
        self.assertIn(job_id, result["requeued"])
        bumped = self.store.get_job(job_id)["fence_token"]
        self.assertEqual(bumped, 2)
        self.assertFalse(self.store.renew_job_lease(job_id, "worker-a", fence_token=token))
        with self.assertRaises(StaleFenceError):
            self.store.finish_job(job_id, "DONE", fence_token=token)
        self.assertEqual(self.store.get_job(job_id)["status"], "QUEUED")
        second = self.store.claim_job("worker-b", lease_seconds=60)
        self.assertEqual(second["job_id"], job_id)
        self.assertEqual(second["fence_token"], 3)
        with self.assertRaises(StaleFenceError):
            self.store.finish_job(job_id, "DONE", fence_token=2)
        self.store.finish_job(job_id, "DONE", fence_token=3)
        self.assertEqual(self.store.get_job(job_id)["status"], "DONE")

    def test_fenced_writes_reject_stale_attempt(self) -> None:
        eng = "eng_" + new_id("x")
        event_id = new_id("evt")
        self.store.append_event({"event_id": event_id, "engagement_id": eng, "type": "run.created"})
        job = self.store.enqueue_job("run", {"n": "pg-fence-2"}, engagement_id=eng)
        job_id = job["job_id"]
        claimed = self.store.claim_job("worker-a", lease_seconds=60)
        token = claimed["fence_token"]
        other = PostgresStore(self.dsn)
        self.addCleanup(other.close)
        approval_id = new_id("apr")
        with self.store.fenced_job(job_id, token):
            self.store.put("findings", f"fnd_{eng}", {"finding_id": "f"}, engagement_id=eng)
            self.store.put(
                "approvals", approval_id,
                {"approval_id": approval_id, "consumed_at": None}, engagement_id=eng,
            )
            # Another worker reclaims the expired attempt while this guard is open.
            with other._conn.transaction():
                other._conn.execute(
                    "UPDATE jobs SET lease_expires_at = now() - interval '5 seconds' "
                    "WHERE job_id = %s", (job_id,),
                )
            self.assertIn(job_id, other.reclaim_expired_jobs(max_attempts=2)["requeued"])
            with self.assertRaises(StaleFenceError):
                self.store.put("findings", f"fnd_stale_{eng}", {"finding_id": "stale"})
            with self.assertRaises(StaleFenceError):
                self.store.append_event(
                    {"event_id": new_id("evt"), "engagement_id": eng, "type": "run.completed"}
                )
            with self.assertRaises(StaleFenceError):
                self.store.record_decision(
                    self._decision(), action=self._action(new_id("act"), eng),
                )
            with self.assertRaises(StaleFenceError):
                self.store.consume_approval(approval_id, "2026-12-29T00:00:00Z")
            with self.assertRaises(StaleFenceError):
                self.store.begin_side_effect(
                    f"se_stale_{eng}", "forge.publish", request_hash="sha256:a",
                )
            with self.assertRaises(StaleFenceError):
                self.store.claim_outbox_receipt("stale-consumer", event_id)
            with self.assertRaises(StaleFenceError):
                self.store.finish_job(job_id, "DONE", fence_token=token)
        self.assertIsNone(self.store.get("findings", f"fnd_stale_{eng}"))
        self.assertIsNone(self.store.get_side_effect(f"se_stale_{eng}"))
        decisions = [e for e in self.store.events(engagement_id=eng) if e["type"] == "action.decision.recorded"]
        self.assertEqual(decisions, [])
        approval = self.store.get("approvals", approval_id)
        self.assertIsNone(approval["consumed_at"])
        self.assertEqual(self.store.get_job(job_id)["status"], "QUEUED")

    def test_side_effects_outbox_receipts_and_consumer_recovery(self) -> None:
        key = "se_pg_" + new_id("k")
        first = self.store.begin_side_effect(key, "forge.publish", request_hash="sha256:a")
        self.assertEqual(first["status"], "STARTED")
        self.store.complete_side_effect(key, {"pr_number": 7, "draft": True})
        replay = self.store.begin_side_effect(key, "forge.publish", request_hash="sha256:a")
        self.assertEqual(replay["status"], "COMPLETED")
        self.assertEqual(replay["result"], {"pr_number": 7, "draft": True})
        with self.assertRaises(ValueError) as reuse:
            self.store.begin_side_effect(key, "forge.publish", request_hash="sha256:b")
        self.assertEqual(str(reuse.exception), "IDEMPOTENCY_KEY_REUSED")
        with self.assertRaises(ValueError) as kind_reuse:
            self.store.begin_side_effect(key, "other.kind", request_hash="sha256:a")
        self.assertEqual(str(kind_reuse.exception), "IDEMPOTENCY_KEY_REUSED")

        event_id = new_id("evt")
        self.store.append_event({"event_id": event_id, "type": "run.created"})
        claimed, receipt = self.store.claim_outbox_receipt("c1", event_id)
        self.assertTrue(claimed)
        self.assertEqual(receipt["status"], "STARTED")
        claimed_again, dup = self.store.claim_outbox_receipt("c1", event_id)
        self.assertFalse(claimed_again)
        self.assertEqual(dup["status"], "STARTED")
        self.store.finish_outbox_receipt("c1", event_id, status="DONE", result={"ok": 1})
        done_again, done = self.store.claim_outbox_receipt("c1", event_id)
        self.assertFalse(done_again)
        self.assertEqual(done["status"], "DONE")
        self.assertEqual(done["result"], {"ok": 1})

        # Failed delivery retries within max_attempts; an exhausted receipt needs retry().
        calls: list[str] = []
        state = {"fail": True}

        def handler(ev: dict) -> dict:
            calls.append(ev["event_id"])
            if state["fail"]:
                raise RuntimeError("transient")
            return {"ok": ev["event_id"]}

        consumer = DurableOutboxConsumer(self.store, "pg-consumer", handler, max_attempts=2)
        item = {"event_id": event_id, "type": "run.created"}
        with self.assertRaises(RuntimeError):
            consumer.process(item)
        state["fail"] = False
        ok = consumer.process(item)
        self.assertFalse(ok["duplicate"])
        self.assertEqual(ok["status"], "DONE")
        self.assertEqual(len(calls), 2)
        triple = consumer.process(item)
        self.assertTrue(triple["duplicate"])
        self.assertEqual(triple["status"], "DONE")
        self.assertEqual(len(calls), 2)

        # Stale STARTED receipt (crashed consumer) is reclaimed after its lease.
        crash_event = new_id("evt")
        self.store.append_event({"event_id": crash_event, "type": "run.created"})
        crashed = DurableOutboxConsumer(self.store, "pg-crash", lambda ev: {"ok": True}, lease_seconds=60)
        self.store.claim_outbox_receipt("pg-crash", crash_event, lease_seconds=60)
        with self.store._conn.transaction():
            self.store._conn.execute(
                "UPDATE outbox_deliveries SET claimed_at = now() - interval '1 hour' "
                "WHERE consumer = 'pg-crash' AND event_id = %s", (crash_event,),
            )
        recovered = crashed.process({"event_id": crash_event, "type": "run.created"})
        self.assertFalse(recovered["duplicate"])
        self.assertEqual(recovered["status"], "DONE")

        # Exhausted FAILED receipt: no rerun until retry_outbox_receipt resets attempts.
        exhaust_event = new_id("evt")
        self.store.append_event({"event_id": exhaust_event, "type": "run.created"})
        exhaust_calls: list[str] = []

        def always_fail(ev: dict) -> dict:
            exhaust_calls.append(ev["event_id"])
            raise RuntimeError("permanent")

        exhaust = DurableOutboxConsumer(self.store, "pg-exhaust", always_fail, max_attempts=1)
        with self.assertRaises(RuntimeError):
            exhaust.process({"event_id": exhaust_event})
        blocked = exhaust.process({"event_id": exhaust_event})
        self.assertTrue(blocked["duplicate"])
        self.assertEqual(blocked["status"], "FAILED")
        self.assertEqual(len(exhaust_calls), 1)
        self.assertTrue(self.store.retry_outbox_receipt("pg-exhaust", exhaust_event))
        with self.assertRaises(RuntimeError):
            exhaust.process({"event_id": exhaust_event})
        self.assertEqual(len(exhaust_calls), 2)
        with self.assertRaises(ValueError) as not_done:
            self.store.retry_outbox_receipt("pg-consumer", event_id)
        self.assertEqual(str(not_done.exception), "RECEIPT_ALREADY_DONE")

    def test_migration_0002_upgrades_from_0001_only(self) -> None:
        try:
            import psycopg
            from psycopg.conninfo import make_conninfo
        except Exception as exc:  # pragma: no cover - depends on environment
            self.skipTest(f"psycopg unavailable: {exc}")
        from aegis import pgstore as pgstore_module

        dbname = "aegis_upgrade_" + new_id("d").lower().replace("-", "_")[:30]
        admin = psycopg.connect(self.dsn, autocommit=True)
        try:
            admin.execute(f'CREATE DATABASE "{dbname}"')
        finally:
            admin.close()
        new_dsn = make_conninfo(self.dsn, dbname=dbname)
        try:
            raw_store = psycopg.connect(new_dsn, autocommit=True)
            try:
                sql_0001 = Path("migrations/0001_init.sql").read_text(encoding="utf-8")
                for stmt in split_sql_statements(sql_0001):
                    raw_store.execute(stmt)
                versions = [r[0] for r in raw_store.execute(
                    "SELECT version FROM schema_migrations ORDER BY version"
                ).fetchall()]
                self.assertEqual(versions, ["0001"])
            finally:
                raw_store.close()
            upgraded = PostgresStore(new_dsn)
            try:
                versions = [r[0] for r in upgraded._conn.execute(
                    "SELECT version FROM schema_migrations ORDER BY version"
                ).fetchall()]
                self.assertEqual(versions, ["0001", "0002", "0003", "0004"])
                cols = {r[0] for r in upgraded._conn.execute(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_name = 'jobs'"
                ).fetchall()}
                self.assertIn("fence_token", cols)
                tables = {r[0] for r in upgraded._conn.execute(
                    "SELECT table_name FROM information_schema.tables "
                    "WHERE table_schema = 'public'"
                ).fetchall()}
                self.assertIn("job_side_effects", tables)
                self.assertIn("outbox_deliveries", tables)
                delivery_cols = {r[0] for r in upgraded._conn.execute(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_name = 'outbox_deliveries'"
                ).fetchall()}
                self.assertTrue({"attempts", "max_attempts", "claimed_at"} <= delivery_cols)
                # Re-applying 0002 twice must stay idempotent.
                sql_0002 = Path("migrations/0002_job_fence.sql").read_text(encoding="utf-8")
                for _ in range(2):
                    with upgraded._conn.transaction():
                        for stmt in split_sql_statements(sql_0002):
                            upgraded._conn.execute(stmt)
            finally:
                upgraded.close()
        finally:
            pgstore_module._ENSURED.discard(new_dsn)
            cleanup = psycopg.connect(self.dsn, autocommit=True)
            try:
                cleanup.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
            finally:
                cleanup.close()


if __name__ == "__main__":
    unittest.main()
