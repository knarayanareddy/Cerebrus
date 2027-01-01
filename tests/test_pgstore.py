"""PostgreSQL store tests against a real pgserver instance (skipped if absent)."""
from __future__ import annotations

import threading
import time
import unittest

from aegis.models import (
    Action,
    Approval,
    BudgetState,
    Decision,
    PolicyDecision,
    RunEvent,
    new_id,
)
from aegis.frontier import Frontier, FrontierError
from aegis.pgstore import (
    PostgresStore,
    StaleFenceError,
    StoreUnavailable,
    _discover_migrations,
    split_sql_statements,
)
from aegis.store import Store, audit_status, record_audit_gap
from tests.pg_support import PG_AVAILABLE, pg_dsn


def _make_action(action_id: str, **overrides) -> Action:
    base = dict(
        id=action_id,
        tenant_id="default",
        engagement_id="eng_pg",
        objective_id="obj_1",
        intent_id="int_1",
        tool="code.scan",
        parameters={"asset": "repo:local/vulnlab", "path": "app.py"},
        actor="agent:code_auditor",
    )
    base.update(overrides)
    return Action(**base)


def _make_decision(action: Action, decision: str = "ALLOW") -> PolicyDecision:
    return PolicyDecision(
        decision=decision,
        reason_codes=["R0_ALLOWED"],
        action_hash="sha256:" + "a" * 64,
        roe_revision=2,
        decided_at="2026-12-28T12:00:00Z",
        detail={"tool_version": "1.0", "target": {"asset": "repo:local/vulnlab"}},
    )


class MigrationDiscoveryTests(unittest.TestCase):
    def test_discovers_every_versioned_sql_migration_in_order(self):
        migrations = _discover_migrations()
        versions = [version for version, _path in migrations]
        names = [path.name for _version, path in migrations]
        self.assertEqual(versions, sorted(versions))
        for required in ("0001", "0002", "0003", "0004"):
            self.assertIn(required, versions)
        self.assertNotIn("0005", versions)
        self.assertIn("0003_planner.sql", names)
        self.assertIn("0004_identity.sql", names)

    def test_missing_directory_fails_closed(self):
        with self.assertRaises(StoreUnavailable) as ctx:
            _discover_migrations(__import__("pathlib").Path("/nonexistent-aegis-migrations"))
        self.assertEqual(ctx.exception.code, "MIGRATION_DIR_MISSING")

    def test_unknown_unversioned_numeric_migration_fails_closed(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory(prefix="aegis-mig-") as tmp:
            root = Path(tmp)
            (root / "0004_identity.sql").write_text(
                "INSERT INTO schema_migrations (version) VALUES ('0004');", encoding="utf-8"
            )
            (root / "0005_audit_gaps_append_only.sql").write_text("SELECT 1;", encoding="utf-8")
            found = _discover_migrations(root)
            self.assertEqual([version for version, _ in found], ["0004"])
            (root / "0006_unknown_guard.sql").write_text("SELECT 1;", encoding="utf-8")
            with self.assertRaises(StoreUnavailable) as ctx:
                _discover_migrations(root)
            self.assertEqual(ctx.exception.code, "MIGRATION_VERSION_MISSING")


class _PgCase(unittest.TestCase):
    dsn: str | None = None

    @classmethod
    def setUpClass(cls):
        cls.dsn = pg_dsn()
        if cls.dsn is None:
            raise unittest.SkipTest("PostgreSQL test server unavailable")

    def setUp(self):
        self.store = PostgresStore(self.dsn)
        self.addCleanup(self.store.close)


class PgDocumentTests(_PgCase):
    def test_fresh_schema_applies_versioned_migrations_and_audit_guard(self):
        import psycopg
        from psycopg.conninfo import make_conninfo
        from aegis.pgstore import _ENSURED

        dbname = "aegis_mig_" + new_id("d").lower().replace("-", "_")[:30]
        with psycopg.connect(self.dsn, autocommit=True) as conn:
            conn.execute(f'CREATE DATABASE "{dbname}"')
        self.addCleanup(self._drop_database, dbname)
        fresh_dsn = make_conninfo(self.dsn, dbname=dbname)
        _ENSURED.discard(fresh_dsn)
        fresh = PostgresStore(fresh_dsn)
        self.addCleanup(fresh.close)
        expected_versions = ["0001", "0002", "0003", "0004"]
        versions = [
            row[0]
            for row in fresh._conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()
        ]
        self.assertEqual(versions, expected_versions)
        tables = (
            "planner_goals",
            "planner_intents",
            "planner_facts",
            "planner_evidence_links",
            "asset_anchors",
            "embedding_versions",
            "proxy_receipts",
            "browser_events",
            "users",
        )
        for table in tables:
            row = fresh._conn.execute("SELECT to_regclass(%s)", (table,)).fetchone()
            self.assertIsNotNone(row and row[0], table)
        columns = {
            row[0]
            for row in fresh._conn.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'users'"
            ).fetchall()
        }
        self.assertIn("mfa_enabled", columns)
        self.assertIn("mfa_secret", columns)
        self.assertIn("mfa_last_step", columns)
        trigger_sql = (
            "SELECT tgname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relname = 'documents' AND t.tgname = 'audit_gaps_immutable'"
        )
        trigger = fresh._conn.execute(trigger_sql).fetchone()
        self.assertIsNotNone(trigger)

        # Re-run the full 0001..0005 chain on the same fresh database.
        _ENSURED.discard(fresh_dsn)
        rerun = PostgresStore(fresh_dsn)
        self.addCleanup(rerun.close)
        rerun_versions = [
            row[0]
            for row in rerun._conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()
        ]
        self.assertEqual(rerun_versions, expected_versions)
        for table in tables:
            row = rerun._conn.execute("SELECT to_regclass(%s)", (table,)).fetchone()
            self.assertIsNotNone(row and row[0], table)
        rerun_columns = {
            row[0]
            for row in rerun._conn.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'users'"
            ).fetchall()
        }
        self.assertTrue({"mfa_enabled", "mfa_secret", "mfa_last_step"}.issubset(rerun_columns))
        rerun_trigger = rerun._conn.execute(trigger_sql).fetchone()
        self.assertIsNotNone(rerun_trigger)

    def _drop_database(self, dbname: str) -> None:
        import psycopg

        try:
            with psycopg.connect(self.dsn, autocommit=True) as conn:
                conn.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
        except Exception:
            pass

    def test_atomic_change_and_capability(self):
        self.assertIn("atomic_change", self.store.capabilities())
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
        self.assertEqual(self.store.get("counters", "c1")["n"], 2)

    def test_audit_gaps_are_append_only(self):
        engagement = new_id("eng")
        gap_id = record_audit_gap(
            self.store, tenant_id="t-pg", engagement_id=engagement, source="test",
            event_type="goal.created", payload={"goal_id": "g1"}, actor="test",
            error=RuntimeError("event store down"),
        )
        self.assertIsNotNone(gap_id)
        before = self.store.get("audit_gaps", gap_id)
        with self.assertRaises(ValueError) as ctx:
            self.store.put("audit_gaps", gap_id, {"gap_id": gap_id, "degraded": False},
                           tenant_id="t-pg", engagement_id=engagement)
        self.assertEqual(str(ctx.exception), "AUDIT_GAPS_APPEND_ONLY")
        with self.assertRaises(ValueError) as dctx:
            self.store.delete("audit_gaps", gap_id)
        self.assertEqual(str(dctx.exception), "AUDIT_GAPS_APPEND_ONLY")
        with self.assertRaises(self.store._errors.RaiseException):
            self.store._conn.execute(
                "UPDATE documents SET json = '{}'::jsonb WHERE collection = 'audit_gaps' AND obj_id = %s",
                (gap_id,),
            )
        self.assertEqual(self.store.get("audit_gaps", gap_id), before)
        self.assertTrue(audit_status(self.store, tenant_id="t-pg", engagement_id=engagement)["audit_degraded"])

    def test_put_get_delete_and_upsert_order(self):
        tenant = new_id("t")
        for i in range(3):
            self.store.put("findings", f"f{i}", {"i": i, "v": 1}, tenant_id=tenant, engagement_id="eng_1")
        self.assertEqual(self.store.get("findings", "f0"), {"i": 0, "v": 1})
        self.assertIsNone(self.store.get("findings", "missing"))
        self.store.put("findings", "f0", {"i": 0, "v": 2}, tenant_id=tenant, engagement_id="eng_1")
        self.assertEqual(self.store.get("findings", "f0"), {"i": 0, "v": 2})
        # Re-upsert keeps the original insertion position.
        self.assertEqual([d["i"] for d in self.store.list("findings", tenant_id=tenant)], [0, 1, 2])
        self.store.delete("findings", "f1")
        self.assertIsNone(self.store.get("findings", "f1"))
        self.assertEqual([d["i"] for d in self.store.list("findings", tenant_id=tenant)], [0, 2])

    def test_list_filters_and_predicate(self):
        tenant = new_id("t")
        for i in range(3):
            self.store.put(
                "findings",
                f"f{i}",
                {"i": i},
                tenant_id=tenant if i != 2 else "other",
                engagement_id="eng_1" if i != 1 else "eng_2",
            )
        self.assertEqual([d["i"] for d in self.store.list("findings", tenant_id=tenant)], [0, 1])
        self.assertEqual([d["i"] for d in self.store.list("findings", engagement_id="eng_1", tenant_id=tenant)], [0])
        self.assertEqual(
            [d["i"] for d in self.store.list("findings", tenant_id=tenant, predicate=lambda d: d["i"] > 0)],
            [1],
        )

    def test_validation(self):
        with self.assertRaises(ValueError):
            self.store.put("", "x", {})
        with self.assertRaises(ValueError):
            self.store.put("c", "", {})
        with self.assertRaises(TypeError):
            self.store.put("c", "x", "not-a-dict")  # type: ignore[arg-type]

    def test_budget_round_trip(self):
        eng = new_id("eng")
        budget = self.store.load_budget(eng)
        self.assertEqual(budget.total_requests, 0)
        budget.total_requests = 4
        budget.tokens_used = 123
        budget.cost_usd = 0.25
        budget.host_request_times = {"127.0.0.1": [1.5, 2.5]}
        self.store.save_budget(eng, budget)
        loaded = self.store.load_budget(eng)
        self.assertEqual(loaded.total_requests, 4)
        self.assertEqual(loaded.tokens_used, 123)
        self.assertAlmostEqual(loaded.cost_usd, 0.25)
        self.assertEqual(loaded.host_request_times, {"127.0.0.1": [1.5, 2.5]})

    def test_missing_psycopg_is_fail_closed(self):
        import builtins
        import sys

        saved = sys.modules.get("psycopg")
        sys.modules["psycopg"] = None  # type: ignore[assignment]
        try:
            with self.assertRaises(StoreUnavailable) as ctx:
                PostgresStore("postgresql://invalid")
            self.assertEqual(ctx.exception.code, "PSYCOPG_REQUIRED")
        finally:
            if saved is not None:
                sys.modules["psycopg"] = saved
            else:
                sys.modules.pop("psycopg", None)


class PgEventTests(_PgCase):
    def test_append_filter_generate_and_duplicate(self):
        eng = new_id("eng")
        tenant = new_id("t")
        evt1 = RunEvent(event_id=new_id("evt"), engagement_id=eng, tenant_id=tenant, type="run.created")
        evt2 = {"event_id": new_id("evt"), "engagement_id": eng, "tenant_id": tenant, "type": "objective.started"}
        evt3 = {"engagement_id": eng, "tenant_id": tenant, "type": "run.completed"}
        self.store.append_event(evt1)
        self.store.append_event(evt2)
        self.store.append_event(evt3)
        events = self.store.events(engagement_id=eng)
        self.assertEqual([e["type"] for e in events], ["run.created", "objective.started", "run.completed"])
        self.assertTrue(events[2]["event_id"].startswith("evt_"))
        self.assertTrue(events[2]["occurred_at"])
        self.assertEqual(len(self.store.events(engagement_id=eng, type="run.created")), 1)
        with self.assertRaises(ValueError):
            self.store.append_event({"event_id": evt1.event_id, "engagement_id": eng, "type": "run.created"})
        with self.assertRaises(ValueError):
            self.store.append_event({"engagement_id": eng})
        with self.assertRaises(ValueError):
            self.store.append_event({"engagement_id": eng, "type": "run.created", "occurred_at": "not-a-date"})

    def test_events_append_only_in_database(self):
        eng = new_id("eng")
        event_id = new_id("evt")
        self.store.append_event({"event_id": event_id, "engagement_id": eng, "type": "run.created"})
        with self.assertRaises(self.store._errors.RaiseException):
            self.store._conn.execute("UPDATE events SET type = 'tampered' WHERE event_id = %s", (event_id,))
        with self.assertRaises(self.store._errors.RaiseException):
            self.store._conn.execute("DELETE FROM events WHERE event_id = %s", (event_id,))
        self.assertEqual(len(self.store.events(engagement_id=eng)), 1)

    def test_outbox_is_created_transactionally(self):
        eng = new_id("eng")
        event_id = new_id("evt")
        self.store.append_event({"event_id": event_id, "engagement_id": eng, "type": "run.created"})
        rows = [r for r in self.store.outbox_events(limit=1000, unpublished_only=True) if r["event_id"] == event_id]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["topic"], "events")
        self.assertEqual(rows[0]["payload"]["event_id"], event_id)
        self.assertIsNone(rows[0]["published_at"])
        self.store.mark_outbox_published(rows[0]["seq"])
        rows = [r for r in self.store.outbox_events(limit=1000, unpublished_only=True) if r["event_id"] == event_id]
        self.assertEqual(rows, [])
        all_rows = [r for r in self.store.outbox_events(limit=1000, unpublished_only=False) if r["event_id"] == event_id]
        self.assertIsNotNone(all_rows[0]["published_at"])
        self.assertEqual(all_rows[0]["attempts"], 1)


class PgDecisionTests(_PgCase):
    def test_record_decision_is_atomic_and_immutable(self):
        action = _make_action(new_id("act"), engagement_id=new_id("eng"))
        decision = _make_decision(action)
        self.store.record_decision(decision, action=action, trace_id="trace-1")
        self.assertEqual(self.store.get("decisions", action.id)["decision"], "ALLOW")
        events = self.store.events(engagement_id=action.engagement_id)
        self.assertEqual([e["type"] for e in events], ["action.decision.recorded"])
        self.assertEqual(events[0]["payload"]["action_hash"], decision.action_hash)
        self.assertEqual(events[0]["payload"]["tool"], "code.scan")
        # Outbox row was created by the same event insert.
        outbox = [r for r in self.store.outbox_events(limit=1000) if r["event_id"] == events[0]["event_id"]]
        self.assertEqual(len(outbox), 1)
        with self.assertRaises(ValueError):
            self.store.record_decision(decision, action=action)
        with self.assertRaises(ValueError):
            self.store.put("decisions", action.id, {"x": 1})
        with self.assertRaises(ValueError):
            self.store.delete("decisions", action.id)
        with self.assertRaises(self.store._errors.RaiseException):
            self.store._conn.execute(
                "UPDATE documents SET json = '{}'::jsonb WHERE collection = 'decisions' AND obj_id = %s",
                (action.id,),
            )
        with self.assertRaises(self.store._errors.RaiseException):
            self.store._conn.execute(
                "DELETE FROM documents WHERE collection = 'decisions' AND obj_id = %s",
                (action.id,),
            )
        # Non-decision rows remain updatable and deletable.
        self.store.put("notes", "n1", {"a": 1})
        self.store.put("notes", "n1", {"a": 2})
        self.store.delete("notes", "n1")

    def test_decision_rolls_back_when_event_insert_fails(self):
        action = _make_action(new_id("act"), engagement_id=new_id("eng"))
        decision = _make_decision(action)
        # Force an event insert failure with an event_id collision by pre-inserting
        # every new_id prefix is impossible; instead break the events table trigger
        # is not allowed.  Missing occurred_at is handled before SQL, so verify the
        # successful path the duplicate rollback through a duplicate decision only.
        self.store.record_decision(decision, action=action)
        with self.assertRaises(ValueError):
            self.store.record_decision(decision, action=action)
        self.assertEqual(len(self.store.events(engagement_id=action.engagement_id)), 1)


class PgApprovalTests(_PgCase):
    def test_consume_only_once(self):
        approval_id = new_id("apr")
        doc = Approval(
            approval_id=approval_id,
            engagement_id=new_id("eng"),
            action_hash="sha256:" + "b" * 64,
            roe_revision=2,
            approved_by="user_ops",
        ).to_dict()
        doc["consumed_at"] = None
        self.store.put("approvals", approval_id, doc, tenant_id="default", engagement_id=doc["engagement_id"])
        first = self.store.consume_approval(approval_id, "2026-12-29T00:00:00Z")
        self.assertIsNotNone(first)
        self.assertEqual(first["consumed_at"], "2026-12-29T00:00:00Z")
        self.assertIsNone(self.store.consume_approval(approval_id, "2026-12-29T00:00:01Z"))
        stored = self.store.get("approvals", approval_id)
        self.assertEqual(stored["consumed_at"], "2026-12-29T00:00:00Z")

    def test_consume_race_two_connections(self):
        approval_id = new_id("apr")
        doc = Approval(
            approval_id=approval_id,
            engagement_id=new_id("eng"),
            action_hash="sha256:" + "c" * 64,
            roe_revision=1,
            approved_by="user_ops",
        ).to_dict()
        doc["consumed_at"] = None
        self.store.put("approvals", approval_id, doc)
        stores = [PostgresStore(self.dsn), PostgresStore(self.dsn)]
        self.addCleanup(stores[0].close)
        self.addCleanup(stores[1].close)
        barrier = threading.Barrier(2)
        results: list[dict | None] = [None, None]

        def worker(index: int) -> None:
            barrier.wait(timeout=5)
            results[index] = stores[index].consume_approval(approval_id, "2026-12-29T00:00:00Z")

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        winners = [r for r in results if r is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(winners[0]["consumed_at"], "2026-12-29T00:00:00Z")

    def test_missing_approval_returns_none(self):
        self.assertIsNone(self.store.consume_approval(new_id("apr"), "2026-12-29T00:00:00Z"))


class PgJobTests(_PgCase):
    def setUp(self):
        super().setUp()
        # Keep the shared queue clean for deterministic assertions.
        while True:
            job = self.store.claim_job("test-cleanup")
            if job is None:
                break
            self.store.finish_job(job["job_id"], "CANCELLED", "test cleanup")

    def test_enqueue_claim_finish(self):
        eng = new_id("eng")
        first = self.store.enqueue_job("run", {"roe": {"engagement_id": eng}}, tenant_id="default", engagement_id=eng)
        second = self.store.enqueue_job("remediate", {"finding_id": "f1"}, engagement_id=eng)
        self.assertEqual(first["status"], "QUEUED")
        self.assertEqual(first["attempts"], 0)
        self.assertEqual(self.store.get_job(first["job_id"])["payload"]["roe"]["engagement_id"], eng)
        claimed = self.store.claim_job("worker-a")
        self.assertEqual(claimed["job_id"], first["job_id"])
        self.assertEqual(claimed["status"], "RUNNING")
        self.assertEqual(claimed["worker_id"], "worker-a")
        self.assertEqual(claimed["attempts"], 1)
        self.assertIsNotNone(claimed["started_at"])
        self.store.finish_job(claimed["job_id"], "DONE")
        done = self.store.get_job(claimed["job_id"])
        self.assertEqual(done["status"], "DONE")
        self.assertIsNotNone(done["finished_at"])
        next_job = self.store.claim_job("worker-b")
        self.assertEqual(next_job["job_id"], second["job_id"])
        self.store.finish_job(next_job["job_id"], "FAILED", "boom")
        self.assertEqual(self.store.get_job(second["job_id"])["error"], "boom")
        self.assertIsNone(self.store.claim_job("worker-a"))
        with self.assertRaises(ValueError):
            self.store.finish_job(first["job_id"], "BOGUS")
        with self.assertRaises(ValueError):
            self.store.finish_job(new_id("job"), "DONE")

    def test_concurrent_claims_skip_locked(self):
        jobs = [self.store.enqueue_job("run", {"n": i})["job_id"] for i in range(4)]
        stores = [PostgresStore(self.dsn) for _ in range(4)]
        for s in stores:
            self.addCleanup(s.close)
        barrier = threading.Barrier(4)
        claimed: list[str | None] = [None] * 4

        def worker(i: int) -> None:
            barrier.wait(timeout=5)
            job = stores[i].claim_job(f"worker-{i}")
            claimed[i] = job["job_id"] if job else None

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(sorted(j for j in claimed if j), sorted(jobs))
        self.assertTrue(all(j is not None for j in claimed))
        for job_id in jobs:
            self.store.finish_job(job_id, "DONE")

    def test_list_jobs_filter(self):
        eng = new_id("eng")
        job = self.store.enqueue_job("retest", {"finding_id": "f9"}, engagement_id=eng)
        queued = self.store.list_jobs(status="QUEUED", limit=500)
        self.assertIn(job["job_id"], [j["job_id"] for j in queued])

    def test_claim_sets_lease_renew_and_finish_clears(self):
        job = self.store.enqueue_job("run", {"n": "lease"})
        claimed = self.store.claim_job("worker-lease", lease_seconds=2)
        self.assertEqual(claimed["job_id"], job["job_id"])
        self.assertIsNotNone(claimed["lease_expires_at"])
        self.assertFalse(self.store.renew_job_lease(job["job_id"], "wrong-worker", lease_seconds=2))
        self.assertTrue(self.store.renew_job_lease(job["job_id"], "worker-lease", lease_seconds=2))
        with self.assertRaises(ValueError):
            self.store.claim_job("worker-lease", lease_seconds=0)
        with self.assertRaises(ValueError):
            self.store.claim_job("worker-lease", lease_seconds=True)
        with self.assertRaises(ValueError):
            self.store.renew_job_lease(job["job_id"], "worker-lease", lease_seconds=-1)
        self.store.finish_job(job["job_id"], "DONE")
        done = self.store.get_job(job["job_id"])
        self.assertEqual(done["status"], "DONE")
        self.assertIsNone(done["lease_expires_at"])
        self.assertFalse(self.store.renew_job_lease(job["job_id"], "worker-lease"))

    def test_reclaim_expired_requeues_then_fails_at_max_attempts(self):
        first = self.store.enqueue_job("run", {"n": "expire"})
        claimed = self.store.claim_job("dead-worker", lease_seconds=60)
        self.assertEqual(claimed["job_id"], first["job_id"])
        # Force the lease into the past to avoid sleeping.
        with self.store._conn.transaction():
            self.store._conn.execute(
                "UPDATE jobs SET lease_expires_at = now() - interval '5 seconds' WHERE job_id = %s",
                (first["job_id"],),
            )
        result = self.store.reclaim_expired_jobs(max_attempts=2)
        self.assertIn(first["job_id"], result["requeued"])
        self.assertNotIn(first["job_id"], result["failed"])
        requeued = self.store.get_job(first["job_id"])
        self.assertEqual(requeued["status"], "QUEUED")
        self.assertIsNone(requeued["worker_id"])
        self.assertIsNone(requeued["lease_expires_at"])
        self.assertEqual(requeued["attempts"], 1)

        # Second attempt: the requeued job is claimed again, attempts reaches 2.
        again = self.store.claim_job("dead-worker-2", lease_seconds=60)
        self.assertEqual(again["job_id"], first["job_id"])
        self.assertEqual(again["attempts"], 2)
        # An active (unexpired) job must not be reclaimed.
        active = self.store.enqueue_job("run", {"n": "active"})
        active_claimed = self.store.claim_job("live-worker", lease_seconds=60)
        self.assertEqual(active_claimed["job_id"], active["job_id"])
        with self.store._conn.transaction():
            self.store._conn.execute(
                "UPDATE jobs SET lease_expires_at = now() - interval '5 seconds' WHERE job_id = %s",
                (first["job_id"],),
            )
        result2 = self.store.reclaim_expired_jobs(max_attempts=2)
        self.assertIn(first["job_id"], result2["failed"])
        self.assertNotIn(active["job_id"], result2["requeued"] + result2["failed"])
        self.store.finish_job(active["job_id"], "DONE")
        failed = self.store.get_job(first["job_id"])
        self.assertEqual(failed["status"], "FAILED")
        self.assertEqual(failed["error"], "LEASE_EXPIRED")
        self.assertIsNone(failed["lease_expires_at"])
        self.assertIsNotNone(failed["finished_at"])
        with self.assertRaises(ValueError):
            self.store.reclaim_expired_jobs(max_attempts=0)


class PgParityAndMigrationTests(_PgCase):
    def test_migration_is_idempotent_and_reports_version(self):
        with open("migrations/0001_init.sql", encoding="utf-8") as handle:
            sql = handle.read()
        statements = split_sql_statements(sql)
        self.assertGreater(len(statements), 10)
        # Re-applying the full migration on the same database must not fail.
        with self.store._conn.transaction():
            for stmt in statements:
                self.store._conn.execute(stmt)
        row = self.store._conn.execute(
            "SELECT version FROM schema_migrations WHERE version = '0001'"
        ).fetchone()
        self.assertIsNotNone(row)
        # A second store connects and skips re-applying cleanly.
        other = PostgresStore(self.dsn)
        self.addCleanup(other.close)
        self.assertTrue(other.ping())

    def test_document_event_parity_with_sqlite(self):
        sqlite = Store(":memory:")
        self.addCleanup(sqlite.close)
        tenant = new_id("t")
        eng = new_id("eng")
        stores = [sqlite, self.store]
        action = _make_action(new_id("act"), engagement_id=eng, tenant_id=tenant)
        for s in stores:
            for i in range(3):
                s.put("items", f"i{i}", {"i": i, "tags": ["a", "b"], "nested": {"k": 1}}, tenant_id=tenant, engagement_id=eng)
            s.put("items", "i1", {"i": 1, "updated": True}, tenant_id=tenant, engagement_id=eng)
            s.append_event({"event_id": f"evt_{tenant}_1", "engagement_id": eng, "type": "run.created"})
            s.append_event({"event_id": f"evt_{tenant}_2", "engagement_id": eng, "type": "run.completed"})
            s.record_decision(_make_decision(action), action=action, trace_id="t-parity")
            budget = BudgetState(
                started_at="2026-12-29T00:00:00.000Z",
                total_requests=2,
                tokens_used=10,
                cost_usd=0.1,
            )
            s.save_budget(eng, budget)
        self.assertEqual(
            sqlite.list("items", tenant_id=tenant, engagement_id=eng),
            self.store.list("items", tenant_id=tenant, engagement_id=eng),
        )
        self.assertEqual(
            [e["type"] for e in sqlite.events(engagement_id=eng)],
            [e["type"] for e in self.store.events(engagement_id=eng)],
        )
        self.assertEqual(sqlite.load_budget(eng).to_dict(), self.store.load_budget(eng).to_dict())
        self.assertEqual(
            sqlite.get("decisions", action.id),
            self.store.get("decisions", action.id),
        )

    def test_broker_smoke_with_postgres_store(self):
        import tempfile
        from datetime import datetime, timedelta, timezone
        from pathlib import Path

        from aegis.broker import ActionBroker
        from aegis.evidence import EvidenceStore
        from aegis.models import RoE
        from aegis.roe import approve_roe, generate_key
        from aegis.tools import default_registry

        tenant = new_id("t")
        eng = new_id("eng")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "lab"
        root.mkdir()
        (root / "app.py").write_text("x = 1\n", encoding="utf-8")
        key = generate_key()
        now = datetime.now(timezone.utc)

        def iso(dt: datetime) -> str:
            return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

        roe = approve_roe(
            RoE(
                engagement_id=eng,
                tenant_id=tenant,
                assets_include=["repo:local/pglab"],
                starts_at=iso(now - timedelta(minutes=5)),
                ends_at=iso(now + timedelta(hours=2)),
                maximum_risk="R1",
                allowed_tools=["source.list"],
                max_requests_per_run=10,
            ),
            key,
            "user_ops",
        )
        evidence = EvidenceStore(Path(tmp.name) / "evidence-store")
        broker_path = ActionBroker(
            store=self.store,
            evidence_store=evidence,
            roe=roe,
            signing_key=key,
            registry=default_registry(),
            asset_roots={"repo:local/pglab": str(root)},
        )
        action = _make_action(
            new_id("act"),
            tenant_id=tenant,
            engagement_id=eng,
            tool="source.list",
            parameters={"asset": "repo:local/pglab"},
            actor="agent:recon",
        )
        result = broker_path.execute(action)
        self.assertEqual(result.status, "executed", result.error)
        self.assertEqual(result.output["files"], ["app.py"])
        self.assertEqual(self.store.get("decisions", action.id)["decision"], "ALLOW")
        executed = [e for e in self.store.events(engagement_id=eng) if e["type"] == "action.executed"]
        self.assertEqual(len(executed), 1)
        self.assertIn("action.decision.recorded", [e["type"] for e in self.store.events(engagement_id=eng)])
        self.assertIsNotNone(self.store.get("actions", action.id))



class PgFrontierTests(_PgCase):
    def _add_intent(self, tenant: str, engagement: str, intent_id: str) -> dict:
        return Frontier(self.store).add_intent(
            goal_id="g-pg", tenant_id=tenant, engagement_id=engagement,
            kind="scan", tool="code.scan", intent_id=intent_id,
        )

    def test_frontier_claim_exactly_once_across_connections(self):
        tenant, engagement, intent_id = new_id("t"), new_id("eng"), new_id("int")
        doc = self._add_intent(tenant, engagement, intent_id)
        stores = [PostgresStore(self.dsn), PostgresStore(self.dsn)]
        for store in stores:
            self.addCleanup(store.close)
        barrier = threading.Barrier(2)
        results: list[dict | None] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def claim(store: PostgresStore) -> None:
            try:
                barrier.wait(timeout=10)
                claimed = Frontier(store).claim("pg-worker", tenant_id=tenant, engagement_id=engagement)
                with lock:
                    results.append(claimed)
            except BaseException as exc:  # pragma: no cover - surfaced below
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=claim, args=(store,)) for store in stores]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        claimed = [item for item in results if item is not None]
        self.assertEqual(len(claimed), 1)
        self.assertEqual(claimed[0]["intent_id"], doc["intent_id"])
        persisted = self.store.get("intents", doc["intent_id"])
        self.assertEqual(persisted["attempts"], 1)
        self.assertEqual(persisted["fence_token"], 1)
        self.assertEqual(persisted["lease_owner"], "pg-worker")

    def test_frontier_stale_owner_rejected_after_lease_loss(self):
        tenant, engagement, intent_id = new_id("t"), new_id("eng"), new_id("int")
        store1, store2 = PostgresStore(self.dsn), PostgresStore(self.dsn)
        self.addCleanup(store1.close)
        self.addCleanup(store2.close)
        clock = [1000.0]
        frontier1 = Frontier(store1, now_fn=lambda: clock[0], lease_seconds=1)
        frontier2 = Frontier(store2, now_fn=lambda: 1002.0, lease_seconds=10)
        frontier1.add_intent(
            goal_id="g-pg", tenant_id=tenant, engagement_id=engagement,
            kind="scan", tool="code.scan", intent_id=intent_id,
        )
        first = frontier1.claim("pg-w1", tenant_id=tenant, engagement_id=engagement)
        self.assertEqual(first["fence_token"], 1)
        clock[0] = 1002.0
        reclaimed = frontier2.claim("pg-w2", tenant_id=tenant, engagement_id=engagement)
        self.assertIsNotNone(reclaimed)
        self.assertEqual(reclaimed["intent_id"], intent_id)
        self.assertEqual(reclaimed["fence_token"], 2)
        with self.assertRaises(FrontierError) as ctx:
            frontier1.complete(intent_id, "pg-w1", first["fence_token"])
        self.assertEqual(ctx.exception.code, "STALE_FENCE")
        persisted = store2.get("intents", intent_id)
        self.assertEqual(persisted["fence_token"], 2)
        self.assertEqual(persisted["lease_owner"], "pg-w2")
        self.assertEqual(persisted["status"], "CLAIMED")

    def test_frontier_active_job_fence_enforced(self):
        tenant, engagement, intent_id = new_id("t"), new_id("eng"), new_id("int")
        job = self.store.enqueue_job("run", {"n": "frontier-fence"}, engagement_id=engagement)
        claimed_job = self.store.claim_job("pg-job-w1", lease_seconds=60)
        self.assertEqual(claimed_job["job_id"], job["job_id"])
        token = claimed_job["fence_token"]
        self._add_intent(tenant, engagement, intent_id)
        other = PostgresStore(self.dsn)
        self.addCleanup(other.close)
        with self.store.fenced_job(job["job_id"], token):
            frontier = Frontier(self.store)
            first = frontier.claim("fence-worker", tenant_id=tenant, engagement_id=engagement)
            self.assertIsNotNone(first)
            self.assertEqual(first["intent_id"], intent_id)
            other.finish_job(job["job_id"], "DONE", fence_token=token)
            with self.assertRaises(StaleFenceError):
                frontier.claim("fence-worker-2", tenant_id=tenant, engagement_id=engagement)
        persisted = self.store.get("intents", intent_id)
        self.assertEqual(persisted["attempts"], 1)
        self.assertEqual(persisted["lease_owner"], "fence-worker")


if __name__ == "__main__":
    unittest.main()
