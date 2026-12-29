#!/usr/bin/env python3
"""PostgreSQL + pgvector smoke test for the AEGIS v1.0 data layer.

Run with the test venv that has ``pgserver`` and ``psycopg``:

    .tools/venv/bin/python scripts/pg_smoke.py

With system Python (no psycopg) it prints a skipped result and exits 0.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> int:
    from tests.pg_support import PG_AVAILABLE, pg_dsn, stop_pg

    if not PG_AVAILABLE:
        print(json.dumps({"ok": True, "skipped": True, "reason": "pgserver/psycopg not installed"}))
        return 0
    dsn = pg_dsn()
    if not dsn:
        print(json.dumps({"ok": True, "skipped": True, "reason": "PostgreSQL test server unavailable"}))
        return 0
    try:
        from aegis.models import Action, BudgetState, Decision, PolicyDecision, new_id
        from aegis.outbox import EventBus, OutboxRelay
        from aegis.pgstore import PostgresStore

        store = PostgresStore(dsn)
        try:
            eng = new_id("eng")
            store.put("engagements", eng, {"engagement_id": eng, "name": "smoke"}, tenant_id="default", engagement_id=eng)
            assert store.get("engagements", eng)["name"] == "smoke"

            action = Action(
                id=new_id("act"),
                tenant_id="default",
                engagement_id=eng,
                objective_id="obj",
                intent_id="int",
                tool="code.scan",
                parameters={"asset": "repo:local/smoke", "path": "app.py"},
                actor="agent:smoke",
            )
            decision = PolicyDecision(
                decision=Decision.ALLOW.value,
                reason_codes=["R0_ALLOWED"],
                action_hash="sha256:" + "a" * 64,
                roe_revision=1,
            )
            store.record_decision(decision, action=action, trace_id="smoke")
            assert store.get("decisions", action.id)["decision"] == "ALLOW"

            store.save_budget(eng, BudgetState(total_requests=1, tokens_used=3, cost_usd=0.01))
            assert store.load_budget(eng).total_requests == 1

            approval_id = new_id("apr")
            store.put(
                "approvals",
                approval_id,
                {"approval_id": approval_id, "consumed_at": None},
            )
            assert store.consume_approval(approval_id, "2026-12-29T00:00:00Z") is not None
            assert store.consume_approval(approval_id, "2026-12-29T00:00:00Z") is None

            job = store.enqueue_job("run", {"engagement_id": eng}, engagement_id=eng)
            claimed = store.claim_job("smoke-worker")
            assert claimed and claimed["job_id"] == job["job_id"]
            store.finish_job(claimed["job_id"], "DONE")

            relay = OutboxRelay(store)
            bus = EventBus()
            sub = bus.subscribe()
            summary = bus.pump(relay)
            assert summary["published"] >= 1 and not sub.empty()
            assert relay.pending() == []
            print(
                json.dumps(
                    {
                        "ok": True,
                        "skipped": False,
                        "events": len(store.events(engagement_id=eng)),
                        "outbox_published": summary["published"],
                    }
                )
            )
            return 0
        finally:
            store.close()
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}))
        return 1
    finally:
        stop_pg()


if __name__ == "__main__":
    raise SystemExit(main())
