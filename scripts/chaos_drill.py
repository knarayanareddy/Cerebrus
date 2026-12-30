#!/usr/bin/env python3
"""Local SQLite chaos and recovery drill matrix for AEGIS v2 (V2-15).

Runs seven local-only scenarios with no network and no secrets:

1. reclaim_storm_concurrent_workers — crashed claims + lease expiry + concurrent
   workers reclaim/complete; durable side-effect idempotency prevents duplicate
   remote objects.
2. stale_fence_writes_rejected — an old worker cannot heartbeat/complete/fail/
   release after another worker reclaimed the expired lease.
3. store_reopen_restart — close and reopen the SQLite store + encrypted evidence
   store; persisted state, evidence and lease fencing survive.
4. clock_skew_leases — an ahead clock can reclaim (and fences the old owner) but
   the old owner's writes are rejected; a behind clock cannot steal a valid lease.
5. expired_approval_mid_execution — an R2 action whose approval expires before
   execution stays pending_approval with no tool call; a consumed/expired
   approval cannot be reused; and an approval that expires during an in-flight
   authorized action completes exactly once with one side effect while any
   replay/new action after expiry is blocked with no further side effect.
6. backup_restore_roundtrip — SQLite backup + evidence directory copy restored
   into a fresh directory; goal/intent/evidence/bundle verify and execution resumes.
7. duplicate_remote_object_guard — LocalGitForge retry returns the same draft
   branch/commit; SideEffectLedger replay returns the first result without a
   second side effect and rejects key reuse with a different request hash.

All state lives in temporary directories and is removed at the end. This drill
does not exercise PostgreSQL, Docker, Kubernetes or remote GitHub; those stay
explicitly unverified caps.

Usage:
    python3 scripts/chaos_drill.py --out /tmp/aegis-chaos.json
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.broker import ActionBroker  # noqa: E402
from aegis.egress import EgressGuard  # noqa: E402
from aegis.evidence import EvidenceStore, save_artifact  # noqa: E402
from aegis.forge import LocalGitForge  # noqa: E402
from aegis.frontier import Frontier, FrontierError  # noqa: E402
from aegis.models import (  # noqa: E402
    Action,
    EvidenceArtifact,
    RoE,
    ToolManifest,
    new_id,
)
from aegis.outbox import SideEffectLedger  # noqa: E402
from aegis.planner import GoalStore  # noqa: E402
from aegis.roe import approve_roe, generate_key  # noqa: E402
from aegis.scope import ScopeMatcher  # noqa: E402
from aegis.store import Store  # noqa: E402
from aegis.tools import ToolRegistry  # noqa: E402

CONTRACT = "aegis-chaos-v1"
TENANT = "chaos-tenant"
ENGAGEMENT = "chaos-engagement"
SCENARIOS = (
    "reclaim_storm_concurrent_workers",
    "stale_fence_writes_rejected",
    "store_reopen_restart",
    "clock_skew_leases",
    "expired_approval_mid_execution",
    "backup_restore_roundtrip",
    "duplicate_remote_object_guard",
)


class Clock:
    """Thread-safe controllable epoch-seconds clock."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self.now

    def advance(self, seconds: float) -> None:
        with self._lock:
            self.now += float(seconds)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _git_info() -> tuple[str, bool]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    commit = os.environ.get("AEGIS_CHAOS_COMMIT", "").strip()
    try:
        if not commit:
            commit = subprocess.run(
                ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=5, env=env, check=True,
            ).stdout.strip()
        status = subprocess.run(
            ["git", "-C", str(ROOT), "status", "--porcelain"],
            capture_output=True, text=True, timeout=5, env=env, check=True,
        ).stdout.strip()
        dirty = bool(status)
    except Exception:
        commit = commit or "unknown"
        dirty = True
    return commit, dirty


def _new_goal(store: Store, *, title: str) -> dict:
    return GoalStore(store).create(
        title=title,
        tenant_id=TENANT,
        engagement_id=ENGAGEMENT,
        activate=True,
    )


def _remote_object_once(store: Store, intent_id: str, *, clock: Callable[[], float]) -> dict:
    """Durable idempotent remote-object create keyed by intent id.

    Uses Store.atomic_change (BEGIN IMMEDIATE), so concurrent connections cannot
    create two objects for the same intent. Returns whether this call created it.
    """

    def choose(docs: list[dict]) -> tuple[str, dict, str, str] | None:
        for doc in docs:
            if isinstance(doc, dict) and doc.get("obj_id") == intent_id:
                return None
        return (
            intent_id,
            {
                "obj_id": intent_id,
                "intent_id": intent_id,
                "tenant_id": TENANT,
                "engagement_id": ENGAGEMENT,
                "created_at": clock(),
            },
            TENANT,
            ENGAGEMENT,
        )

    try:
        written = store.atomic_change("remote_objects", choose)
    except Exception as exc:
        # Store.atomic_change is used directly; surface failures to the scenario.
        raise RuntimeError(f"remote object write failed: {type(exc).__name__}") from exc
    if written is None:
        existing = store.get("remote_objects", intent_id)
        return {"created": False, "document": existing}
    return {"created": True, "document": written}


def scenario_reclaim_storm(work_root: Path) -> dict:
    db_path = work_root / "reclaim.db"
    clock = Clock()
    lease_seconds = 2.0
    max_attempts = 5
    total_intents = 12

    store = Store(db_path)
    try:
        goal = _new_goal(store, title="chaos reclaim storm")
        frontier = Frontier(store, now_fn=clock, lease_seconds=lease_seconds, max_attempts=max_attempts)
        crashed = [
            ("int_crash_before", 30),
            ("int_crash_after_object", 20),
            ("int_crash_after_exec", 10),
        ]
        for intent_id, priority in crashed:
            frontier.add_intent(
                goal_id=goal["goal_id"], tenant_id=TENANT, engagement_id=ENGAGEMENT,
                kind="chaos", tool="code.scan", description=intent_id,
                parameters={}, priority=priority, intent_id=intent_id,
            )
        for index in range(total_intents - len(crashed)):
            frontier.add_intent(
                goal_id=goal["goal_id"], tenant_id=TENANT, engagement_id=ENGAGEMENT,
                kind="chaos", tool="code.scan", description=f"normal_{index}",
                parameters={}, priority=0,
            )

        # Crash simulation: one worker claims the three prioritized intents and
        # crashes at different points, leaving leases claimed.
        def crash_claim(worker: str, mode: str) -> None:
            doc = frontier.claim(worker, tenant_id=TENANT, engagement_id=ENGAGEMENT)
            if doc is None:
                raise RuntimeError(f"expected a claim for {mode}")
            if mode == "before":
                return
            intent_id = doc["intent_id"]
            created = _remote_object_once(store, intent_id, clock=clock)
            if mode == "after_object":
                return
            frontier.record_execution(
                intent_id, worker_id=worker, fence_token=int(doc["fence_token"]),
                result={"object_created_here": created["created"], "mode": mode},
                tenant_id=TENANT, engagement_id=ENGAGEMENT,
            )

        crash_claim("w-crash", "before")
        crash_claim("w-crash", "after_object")
        crash_claim("w-crash", "after_exec")
    finally:
        store.close()

    # Let all three crashed leases expire.
    clock.advance(lease_seconds + 1.0)

    worker_count = 4
    barrier = threading.Barrier(worker_count + 1)
    results: dict[str, dict] = {}
    errors: list[str] = []
    lock = threading.Lock()

    def worker(name: str) -> None:
        conn: Store | None = None
        stats = {"claimed": 0, "completed": 0, "created_objects": 0, "replayed_objects": 0, "reused_executions": 0}
        try:
            conn = Store(db_path)
            fr = Frontier(conn, now_fn=clock, lease_seconds=lease_seconds, max_attempts=max_attempts)
            barrier.wait(timeout=30)
            while True:
                intent = fr.claim(name, tenant_id=TENANT, engagement_id=ENGAGEMENT)
                if intent is None:
                    break
                stats["claimed"] += 1
                # Small fixed work window so concurrent workers overlap
                # instead of one worker draining the queue first.
                time.sleep(0.005)
                intent_id = intent["intent_id"]
                fence = int(intent["fence_token"])
                saved = fr.load_execution(intent_id, tenant_id=TENANT, engagement_id=ENGAGEMENT)
                if isinstance(saved, dict) and isinstance(saved.get("result"), dict):
                    stats["reused_executions"] += 1
                    result = saved["result"]
                else:
                    created = _remote_object_once(conn, intent_id, clock=clock)
                    if created["created"]:
                        stats["created_objects"] += 1
                    else:
                        stats["replayed_objects"] += 1
                    result = {"object_created_here": created["created"]}
                    fr.record_execution(
                        intent_id, worker_id=name, fence_token=fence, result=result,
                        tenant_id=TENANT, engagement_id=ENGAGEMENT,
                    )
                fr.complete(
                    intent_id, name, fence, result={**result, "status": "COMPLETED"},
                    tenant_id=TENANT, engagement_id=ENGAGEMENT,
                )
                stats["completed"] += 1
        except Exception as exc:
            with lock:
                errors.append(f"{name}: {type(exc).__name__}: {exc}")
        finally:
            if conn is not None:
                conn.close()
            with lock:
                results[name] = stats

    threads = [threading.Thread(target=worker, args=(f"w{i}",), daemon=True) for i in range(worker_count)]
    for thread in threads:
        thread.start()
    barrier.wait(timeout=30)
    for thread in threads:
        thread.join(timeout=120)
    alive = [thread.name for thread in threads if thread.is_alive()]

    check = Store(db_path)
    try:
        intents = check.list("intents", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        objects = check.list("remote_objects", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        executions = check.list("intent_executions", tenant_id=TENANT, engagement_id=ENGAGEMENT)
    finally:
        check.close()

    completed = sum(1 for doc in intents if isinstance(doc, dict) and doc.get("status") == "COMPLETED")
    failed = sum(1 for doc in intents if isinstance(doc, dict) and doc.get("status") == "FAILED")
    object_ids = sorted(str(doc.get("obj_id")) for doc in objects if isinstance(doc, dict))
    unique_objects = len(set(object_ids))
    attempts_sum = sum(int(doc.get("attempts", 0) or 0) for doc in intents if isinstance(doc, dict))
    replayed = sum(int(item.get("replayed_objects", 0)) for item in results.values())
    reused = sum(int(item.get("reused_executions", 0)) for item in results.values())
    created_total = sum(int(item.get("created_objects", 0)) for item in results.values())
    passed = (
        not errors
        and not alive
        and completed == total_intents
        and failed == 0
        and len(objects) == total_intents
        and unique_objects == total_intents
        and sorted(object_ids) == sorted(str(doc.get("intent_id")) for doc in intents if isinstance(doc, dict))
        and len(executions) == total_intents
        and attempts_sum >= total_intents + len(crashed)
        and replayed >= 1
        and reused >= 1
        and len({name for name, item in results.items() if item.get("completed")}) >= 2
        and created_total + replayed + reused == total_intents
    )
    return {
        "passed": passed,
        "evidence": {
            "intents_total": total_intents,
            "completed": completed,
            "failed": failed,
            "workers": worker_count,
            "crashed_attempts": len(crashed),
            "attempts_sum": attempts_sum,
            "remote_objects": len(objects),
            "unique_remote_objects": unique_objects,
            "duplicate_remote_objects": max(0, len(objects) - unique_objects),
            "intent_executions": len(executions),
            "replayed_objects": replayed,
            "reused_executions": reused,
            "errors": errors,
            "threads_alive": alive,
            "per_worker": results,
        },
    }


def scenario_stale_fence(work_root: Path) -> dict:
    db_path = work_root / "stale.db"
    clock = Clock()
    store = Store(db_path)
    try:
        goal = _new_goal(store, title="chaos stale fence")
        frontier = Frontier(store, now_fn=clock, lease_seconds=10.0, max_attempts=3)
        intent = frontier.add_intent(
            goal_id=goal["goal_id"], tenant_id=TENANT, engagement_id=ENGAGEMENT,
            kind="chaos", tool="code.scan", description="stale fence target",
            parameters={},
        )
        intent_id = intent["intent_id"]
        first = frontier.claim("w1", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        clock.advance(11.0)
        second = frontier.claim("w2", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        stale_errors: list[str] = []
        for label, call in (
            ("heartbeat", lambda: frontier.heartbeat(intent_id, "w1", int(first["fence_token"]))),
            ("complete", lambda: frontier.complete(intent_id, "w1", int(first["fence_token"]), result={"stale": True})),
            ("fail", lambda: frontier.fail(intent_id, "w1", int(first["fence_token"]), reason="stale")),
            ("release", lambda: frontier.release(intent_id, "w1", int(first["fence_token"]))),
        ):
            try:
                call()
                stale_errors.append(f"{label}:accepted")
            except FrontierError as exc:
                if exc.code != "STALE_FENCE":
                    stale_errors.append(f"{label}:{exc.code}")
        mid = frontier.get(intent_id, tenant_id=TENANT, engagement_id=ENGAGEMENT) or {}
        mid_unchanged = (
            mid.get("status") == "CLAIMED"
            and mid.get("lease_owner") == "w2"
            and int(mid.get("fence_token", 0) or 0) == int(second["fence_token"])
        )
        frontier.complete(
            intent_id, "w2", int(second["fence_token"]), result={"owner": "w2"},
            tenant_id=TENANT, engagement_id=ENGAGEMENT,
        )
        after: list[str] = []
        for label, call in (
            ("complete", lambda: frontier.complete(intent_id, "w1", int(first["fence_token"]), result={"stale": True})),
            ("release", lambda: frontier.release(intent_id, "w1", int(first["fence_token"]))),
            ("heartbeat", lambda: frontier.heartbeat(intent_id, "w1", int(first["fence_token"]))),
        ):
            try:
                call()
                after.append(f"{label}:accepted")
            except FrontierError as exc:
                if exc.code != "STALE_FENCE":
                    after.append(f"{label}:{exc.code}")
        final = frontier.get(intent_id, tenant_id=TENANT, engagement_id=ENGAGEMENT) or {}
        final_ok = (
            final.get("status") == "COMPLETED"
            and int(final.get("fence_token", 0) or 0) == int(second["fence_token"])
            and final.get("lease_owner") is None
            and (final.get("result") or {}).get("owner") == "w2"
        )
        passed = (
            not stale_errors
            and mid_unchanged
            and not after
            and final_ok
            and int(first["fence_token"]) == 1
            and int(second["fence_token"]) == 2
        )
        return {
            "passed": passed,
            "evidence": {
                "stale_calls_rejected": 7 - len(stale_errors) - len(after),
                "stale_errors": stale_errors,
                "post_complete_stale_errors": after,
                "state_unchanged_while_claimed": mid_unchanged,
                "completed_by_new_owner": final_ok,
                "fence_tokens": [int(first["fence_token"]), int(second["fence_token"])],
            },
        }
    finally:
        store.close()


def scenario_store_reopen(work_root: Path) -> dict:
    base = work_root / "reopen"
    base.mkdir(parents=True, exist_ok=True)
    db_path = base / "aegis.db"
    evidence_root = base / "evidence"
    cipher_key = secrets.token_bytes(32)
    clock = Clock()
    store = Store(db_path)
    evidence = EvidenceStore(evidence_root, cipher_key=cipher_key)
    try:
        goal = _new_goal(store, title="chaos reopen")
        frontier = Frontier(store, now_fn=clock, lease_seconds=10.0, max_attempts=3)
        intent = frontier.add_intent(
            goal_id=goal["goal_id"], tenant_id=TENANT, engagement_id=ENGAGEMENT,
            kind="chaos", tool="code.scan", description="survives reopen", parameters={},
        )
        claimed = frontier.claim("w1", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        artifact = evidence.put(
            b'{"note":"reopen check","token":"synthetic-reopen-value"}',
            kind="tool_output", media_type="application/json",
            engagement_id=ENGAGEMENT, actor="agent:chaos", tenant_id=TENANT,
            source={"action_id": "act_reopen", "tool": "code.scan"}, redact=True,
        )
        save_artifact(store, artifact)
        store.append_event({
            "event_id": new_id("evt"), "engagement_id": ENGAGEMENT, "tenant_id": TENANT,
            "type": "chaos.reopen", "occurred_at": _utc_now(), "payload": {"ok": True},
        })
    finally:
        store.close()

    # Simulate a process/DB restart: new connections over the same files.
    reopened = Store(db_path)
    reopened_evidence = EvidenceStore(evidence_root, cipher_key=cipher_key)
    try:
        reopened_frontier = Frontier(reopened, now_fn=clock, lease_seconds=10.0, max_attempts=3)
        goal_doc = reopened.get("goals", goal["goal_id"])
        evidence_doc = reopened.get("evidence", artifact.evidence_id)
        artifact_restored = EvidenceArtifact.from_dict(evidence_doc) if isinstance(evidence_doc, dict) else None
        artifact_valid = bool(artifact_restored) and reopened_evidence.verify(artifact_restored)
        still_claimed = reopened_frontier.claim("w2", tenant_id=TENANT, engagement_id=ENGAGEMENT) is None
        clock.advance(11.0)
        reclaimed = reopened_frontier.claim("w2", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        completed = False
        if reclaimed is not None and reclaimed["intent_id"] == intent["intent_id"]:
            reopened_frontier.complete(
                reclaimed["intent_id"], "w2", int(reclaimed["fence_token"]),
                result={"resumed": True}, tenant_id=TENANT, engagement_id=ENGAGEMENT,
            )
            final = reopened_frontier.get(intent["intent_id"], tenant_id=TENANT, engagement_id=ENGAGEMENT) or {}
            completed = final.get("status") == "COMPLETED"
        events = reopened.events(ENGAGEMENT)
        passed = (
            isinstance(goal_doc, dict)
            and goal_doc.get("status") == "ACTIVE"
            and artifact_valid
            and still_claimed
            and reclaimed is not None
            and int(reclaimed["fence_token"]) == int(claimed["fence_token"]) + 1
            and completed
            and any(ev.get("type") == "chaos.reopen" for ev in events)
        )
        return {
            "passed": passed,
            "evidence": {
                "goal_survived": isinstance(goal_doc, dict),
                "artifact_verified": artifact_valid,
                "active_lease_survived": still_claimed,
                "reclaim_fence": int(reclaimed["fence_token"]) if reclaimed else None,
                "completed_after_reopen": completed,
                "event_count": len(events),
                "reopen_events_present": any(ev.get("type") == "chaos.reopen" for ev in events),
            },
        }
    finally:
        reopened.close()


def scenario_clock_skew(work_root: Path) -> dict:
    # Part A: ahead clock reclaims an expired-by-its-clock lease; old owner is fenced.
    db_a = work_root / "skew_a.db"
    clock_owner = Clock(1_700_000_000.0)
    clock_ahead = Clock(1_700_000_100.0)
    store = Store(db_a)
    try:
        goal = _new_goal(store, title="chaos skew ahead")
        owner_frontier = Frontier(store, now_fn=clock_owner, lease_seconds=10.0, max_attempts=3)
        ahead_frontier = Frontier(store, now_fn=clock_ahead, lease_seconds=10.0, max_attempts=3)
        intent = owner_frontier.add_intent(
            goal_id=goal["goal_id"], tenant_id=TENANT, engagement_id=ENGAGEMENT,
            kind="chaos", tool="code.scan", description="skew target", parameters={},
        )
        intent_id = intent["intent_id"]
        first = owner_frontier.claim("w-owner", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        second = ahead_frontier.claim("w-ahead", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        stale_rejected = False
        try:
            owner_frontier.heartbeat(intent_id, "w-owner", int(first["fence_token"]))
        except FrontierError as exc:
            stale_rejected = exc.code == "STALE_FENCE"
        ahead_frontier.complete(
            intent_id, "w-ahead", int(second["fence_token"]), result={"owner": "w-ahead"},
            tenant_id=TENANT, engagement_id=ENGAGEMENT,
        )
        final = owner_frontier.get(intent_id, tenant_id=TENANT, engagement_id=ENGAGEMENT) or {}
        ahead_ok = (
            second is not None
            and second["intent_id"] == intent_id
            and int(second["fence_token"]) == int(first["fence_token"]) + 1
            and stale_rejected
            and final.get("status") == "COMPLETED"
        )
    finally:
        store.close()

    # Part B: a behind clock cannot steal a still-valid lease.
    db_b = work_root / "skew_b.db"
    clock_true = Clock(1_700_002_000.0)
    clock_behind = Clock(1_700_001_900.0)
    store_b = Store(db_b)
    try:
        goal_b = _new_goal(store_b, title="chaos skew behind")
        true_frontier = Frontier(store_b, now_fn=clock_true, lease_seconds=10.0, max_attempts=3)
        behind_frontier = Frontier(store_b, now_fn=clock_behind, lease_seconds=10.0, max_attempts=3)
        intent_b = true_frontier.add_intent(
            goal_id=goal_b["goal_id"], tenant_id=TENANT, engagement_id=ENGAGEMENT,
            kind="chaos", tool="code.scan", description="behind clock target", parameters={},
        )
        first_b = true_frontier.claim("w-true", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        behind_claim = behind_frontier.claim("w-behind", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        true_frontier.complete(
            intent_b["intent_id"], "w-true", int(first_b["fence_token"]), result={"owner": "w-true"},
            tenant_id=TENANT, engagement_id=ENGAGEMENT,
        )
        final_b = true_frontier.get(intent_b["intent_id"], tenant_id=TENANT, engagement_id=ENGAGEMENT) or {}
        behind_ok = (
            behind_claim is None
            and final_b.get("status") == "COMPLETED"
            and int(final_b.get("fence_token", 0) or 0) == int(first_b["fence_token"])
        )
    finally:
        store_b.close()

    return {
        "passed": bool(ahead_ok and behind_ok),
        "evidence": {
            "ahead_clock_reclaims_and_fences_old_owner": ahead_ok,
            "old_owner_stale_heartbeat_rejected": stale_rejected,
            "behind_clock_cannot_steal_valid_lease": behind_ok,
            "ahead_fence_token": int(second["fence_token"]) if second else None,
            "behind_claim_was_none": behind_claim is None,
        },
    }


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def scenario_expired_approval(work_root: Path) -> dict:
    db_path = work_root / "approval.db"
    store = Store(db_path)
    evidence_root = work_root / "approval_evidence"
    evidence = EvidenceStore(evidence_root)
    base = datetime.now(timezone.utc)
    clock = {"now": base}

    def now_fn() -> datetime:
        return clock["now"]

    key = generate_key()
    roe = approve_roe(
        RoE(
            engagement_id=ENGAGEMENT,
            tenant_id=TENANT,
            assets_include=["repo:local/chaos", "127.0.0.1"],
            starts_at=_iso(base - timedelta(minutes=5)),
            ends_at=_iso(base + timedelta(hours=2)),
            maximum_risk="R2",
            allowed_tools=["chaos.r2", "chaos.r2.mid"],
        ),
        key,
        "user_ops",
    )
    handler_calls: list[str] = []
    mid_state = {"calls": 0, "side_effects": 0, "expired_during_handler": False}
    mid_holder = {"approval_id": ""}
    registry = ToolRegistry()
    registry.register(
        ToolManifest(
            name="chaos.r2", version="1.0", description="local chaos R2 test tool",
            risk_tier="R2", permissions=["net.egress"], input_schema={}, resource_ceiling={},
        ),
        lambda ctx, params: (handler_calls.append("called") or {"ok": True}),
    )

    def mid_execution_handler(ctx: Any, params: dict) -> dict:
        mid_state["calls"] += 1
        # Simulate slow work: the controlled clock passes the approval expiry
        # while this already-authorized action is in flight.
        clock["now"] = clock["now"] + timedelta(seconds=11)
        approval_doc = store.get("approvals", mid_holder["approval_id"]) or {}
        expires_raw = str(approval_doc.get("expires_at") or "")
        try:
            expires_at = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            mid_state["expired_during_handler"] = bool(clock["now"] >= expires_at)
        except ValueError:
            mid_state["expired_during_handler"] = False
        mid_state["side_effects"] += 1
        return {"ok": True, "side_effects": mid_state["side_effects"]}

    registry.register(
        ToolManifest(
            name="chaos.r2.mid", version="1.0", description="local chaos R2 mid-execution test tool",
            risk_tier="R2", permissions=["net.egress"], input_schema={}, resource_ceiling={},
        ),
        mid_execution_handler,
    )
    broker = ActionBroker(
        store=store, evidence_store=evidence, roe=roe, signing_key=key,
        registry=registry,
        asset_roots={"repo:local/chaos": str(work_root)},
        egress=EgressGuard(ScopeMatcher(roe.assets_include, roe.assets_exclude)),
        now_fn=now_fn,
    )
    try:
        def action(tool: str = "chaos.r2") -> Action:
            return Action(
                id=new_id("act"), tenant_id=TENANT, engagement_id=ENGAGEMENT,
                objective_id="obj_1", intent_id="int_1", tool=tool,
                parameters={"url": "http://127.0.0.1:9/"}, actor="agent:chaos",
            )

        # Approval expires before execution (as if it sat in a queue / worker stalled).
        action_expired = action()
        pending = broker.execute(action_expired)
        approval = broker.create_approval(
            action_expired, approved_by="user_ops", strength="standard", expires_in_seconds=10,
        )
        clock["now"] = base + timedelta(seconds=11)
        expired_result = broker.execute(action())
        expired_stored = store.get("approvals", approval.approval_id) or {}
        expired_blocked = (
            pending.status == "pending_approval"
            and expired_result.status == "pending_approval"
            and "R2_APPROVAL_REQUIRED" in (expired_result.decision.reason_codes or [])
            and len(handler_calls) == 0
            and expired_stored.get("consumed_at") is None
            and "action.executed" not in [ev.get("type") for ev in store.events(ENGAGEMENT)]
        )

        # Valid approval executes once before expiry; replay after expiry is rejected.
        valid_action = action()
        valid_approval = broker.create_approval(
            valid_action, approved_by="user_ops", strength="standard", expires_in_seconds=10,
        )
        valid_result = broker.execute(action())
        calls_after_valid = len(handler_calls)
        clock["now"] = base + timedelta(seconds=25)
        replay_result = broker.execute(action())
        consumed_doc = store.get("approvals", valid_approval.approval_id) or {}
        valid_and_replay = (
            valid_result.status == "executed"
            and calls_after_valid == 1
            and replay_result.status == "pending_approval"
            and len(handler_calls) == 1
            and consumed_doc.get("consumed_at") is not None
        )
        # Approval expires DURING an in-flight authorized action: the action was
        # validated and its single-use approval consumed before the handler ran,
        # so it completes once with one side effect; any replay/new action after
        # expiry is blocked and produces no further side effect.
        clock["now"] = base + timedelta(seconds=30)
        mid_action = action("chaos.r2.mid")
        mid_pending = broker.execute(mid_action)
        mid_approval = broker.create_approval(
            mid_action, approved_by="user_ops", strength="standard", expires_in_seconds=10,
        )
        mid_holder["approval_id"] = mid_approval.approval_id
        mid_result = broker.execute(action("chaos.r2.mid"))
        mid_consumed = store.get("approvals", mid_approval.approval_id) or {}
        mid_replay = broker.execute(action("chaos.r2.mid"))
        mid_after_expiry = broker.execute(action("chaos.r2.mid"))
        mid_ok = (
            mid_pending.status == "pending_approval"
            and mid_result.status == "executed"
            and mid_state["expired_during_handler"] is True
            and mid_state["calls"] == 1
            and mid_state["side_effects"] == 1
            and mid_consumed.get("consumed_at") is not None
            and mid_replay.status == "pending_approval"
            and mid_after_expiry.status == "pending_approval"
            and "R2_APPROVAL_REQUIRED" in (mid_replay.decision.reason_codes or [])
        )
        budget = store.load_budget(ENGAGEMENT)
        passed = bool(expired_blocked and valid_and_replay and mid_ok)
        return {
            "passed": passed,
            "evidence": {
                "expired_before_execution_blocked": expired_blocked,
                "valid_approval_executed_once": valid_result.status == "executed",
                "replay_after_expiry_blocked": replay_result.status == "pending_approval",
                "tool_handler_calls": len(handler_calls),
                "expired_result_status": expired_result.status,
                "mid_execution_approval_expired_during_handler": mid_state["expired_during_handler"],
                "mid_execution_action_completed_once": mid_result.status == "executed",
                "mid_execution_side_effects": mid_state["side_effects"],
                "mid_execution_approval_consumed": mid_consumed.get("consumed_at") is not None,
                "mid_execution_replay_after_expiry_blocked": mid_replay.status == "pending_approval",
                "mid_execution_new_action_after_expiry_blocked": mid_after_expiry.status == "pending_approval",
                "budget_requests": budget.total_requests,
            },
        }
    finally:
        store.close()


def scenario_backup_restore(work_root: Path) -> dict:
    base = work_root / "backup_restore"
    live = base / "live"
    restore = base / "restore"
    live.mkdir(parents=True, exist_ok=True)
    backup_dir = base / "backup"
    backup_dir.mkdir(parents=True, exist_ok=True)
    db_path = live / "aegis.db"
    ev_root = live / "evidence"
    cipher_key = secrets.token_bytes(32)
    bundle_key = secrets.token_bytes(32)
    clock = Clock()

    store = Store(db_path)
    evidence = EvidenceStore(ev_root, cipher_key=cipher_key)
    try:
        goal = _new_goal(store, title="chaos backup restore")
        frontier = Frontier(store, now_fn=clock, lease_seconds=10.0, max_attempts=3)
        intent = frontier.add_intent(
            goal_id=goal["goal_id"], tenant_id=TENANT, engagement_id=ENGAGEMENT,
            kind="chaos", tool="code.scan", description="backup restore target", parameters={},
        )
        claimed = frontier.claim("w1", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        artifact = evidence.put(
            b'{"note":"backup restore check","token":"synthetic-backup-value"}',
            kind="tool_output", media_type="application/json",
            engagement_id=ENGAGEMENT, actor="agent:chaos", tenant_id=TENANT,
            source={"action_id": "act_backup", "tool": "code.scan"}, redact=True,
        )
        save_artifact(store, artifact)
        store.put(
            "runs", "run_chaos_backup",
            {"run_id": "run_chaos_backup", "engagement_id": ENGAGEMENT, "tenant_id": TENANT,
             "status": "COMPLETED", "started_at": _utc_now()},
            tenant_id=TENANT, engagement_id=ENGAGEMENT,
        )
        store.append_event({
            "event_id": new_id("evt"), "engagement_id": ENGAGEMENT, "tenant_id": TENANT,
            "type": "chaos.backup", "occurred_at": _utc_now(), "payload": {"ok": True},
        })
        live_bundle = live / "bundle"
        evidence.export_bundle(
            live_bundle, ENGAGEMENT, [artifact], key=bundle_key,
            roe_hash="sha256:" + "0" * 64, run_id="run_chaos_backup", tenant_id=TENANT,
        )
    finally:
        store.close()

    # Backup: SQLite online backup API + copy evidence directory + copy bundle.
    backup_db = backup_dir / "aegis.db"
    backup_ev = backup_dir / "evidence"
    backup_bundle = backup_dir / "bundle"
    src = sqlite3.connect(str(db_path))
    dst = sqlite3.connect(str(backup_db))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    shutil.copytree(ev_root, backup_ev)
    shutil.copytree(live / "bundle", backup_bundle)
    backup_db_bytes = backup_db.stat().st_size
    evidence_files = sum(1 for path in backup_ev.rglob("*") if path.is_file())

    # Restore into a fresh directory (simulated new host).
    restore.mkdir(parents=True, exist_ok=True)
    restore_db = restore / "aegis.db"
    restore_ev = restore / "evidence"
    restore_bundle = restore / "bundle"
    shutil.copy2(backup_db, restore_db)
    shutil.copytree(backup_ev, restore_ev)
    shutil.copytree(backup_bundle, restore_bundle)

    restored = Store(restore_db)
    restored_evidence = EvidenceStore(restore_ev, cipher_key=cipher_key)
    try:
        goal_doc = restored.get("goals", goal["goal_id"])
        run_doc = restored.get("runs", "run_chaos_backup")
        evidence_doc = restored.get("evidence", artifact.evidence_id)
        restored_artifact = EvidenceArtifact.from_dict(evidence_doc) if isinstance(evidence_doc, dict) else None
        artifact_valid = bool(restored_artifact) and restored_evidence.verify(restored_artifact)
        bundle_check = EvidenceStore.verify_bundle(
            restore_bundle, key=bundle_key, cipher_key=cipher_key
        )
        bundle_ok = bool(bundle_check.get("valid")) and bundle_check.get("signature_valid") is True
        restored_frontier = Frontier(restored, now_fn=clock, lease_seconds=10.0, max_attempts=3)
        # The original lease is still valid at the backup clock value.
        cannot_steal = restored_frontier.claim("w2", tenant_id=TENANT, engagement_id=ENGAGEMENT) is None
        clock.advance(11.0)
        reclaimed = restored_frontier.claim("w2", tenant_id=TENANT, engagement_id=ENGAGEMENT)
        resumed = False
        if reclaimed is not None and reclaimed["intent_id"] == intent["intent_id"]:
            restored_frontier.complete(
                reclaimed["intent_id"], "w2", int(reclaimed["fence_token"]),
                result={"resumed_after_restore": True}, tenant_id=TENANT, engagement_id=ENGAGEMENT,
            )
            final = restored_frontier.get(intent["intent_id"], tenant_id=TENANT, engagement_id=ENGAGEMENT) or {}
            resumed = final.get("status") == "COMPLETED"
        events = restored.events(ENGAGEMENT)
        passed = (
            isinstance(goal_doc, dict)
            and goal_doc.get("status") == "ACTIVE"
            and isinstance(run_doc, dict)
            and run_doc.get("status") == "COMPLETED"
            and artifact_valid
            and bundle_ok
            and cannot_steal
            and reclaimed is not None
            and int(reclaimed["fence_token"]) == int(claimed["fence_token"]) + 1
            and resumed
            and any(ev.get("type") == "chaos.backup" for ev in events)
        )
        return {
            "passed": passed,
            "evidence": {
                "backup_db_bytes": backup_db_bytes,
                "evidence_files_backed_up": evidence_files,
                "goal_restored": isinstance(goal_doc, dict),
                "run_restored": isinstance(run_doc, dict),
                "artifact_verified": artifact_valid,
                "bundle_valid": bool(bundle_check.get("valid")),
                "bundle_signature_valid": bundle_check.get("signature_valid"),
                "active_lease_survived_restore": cannot_steal,
                "resumed_after_restore": resumed,
                "events_restored": len(events),
            },
        }
    finally:
        restored.close()


def scenario_duplicate_remote_guard(work_root: Path) -> dict:
    guard_dir = work_root / "duplicate_guard"
    worktree = guard_dir / "worktree"
    worktree.mkdir(parents=True, exist_ok=True)
    (worktree / "app.py").write_text("old line\n", encoding="utf-8")
    (worktree / "other.py").write_text("unchanged\n", encoding="utf-8")
    (worktree / "app.py").write_text("fixed line\n", encoding="utf-8")
    forge = LocalGitForge(guard_dir, out_dir=guard_dir / "out")
    first = forge.create_draft_pr(
        remediation_id="rem_chaos_retry",
        worktree_dir=worktree,
        files=["app.py"],
        branch_name="aegis/fix-rem_chaos_retry",
        title="Fix synthetic issue",
        body="synthetic retry check",
    )
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    commits_before = subprocess.run(
        ["git", "-C", str(worktree), "rev-list", "--count", "HEAD"],
        capture_output=True, text=True, timeout=10, env=env, check=True,
    ).stdout.strip()
    branches_before = subprocess.run(
        ["git", "-C", str(worktree), "for-each-ref", "--format=%(refname)", "refs/heads"],
        capture_output=True, text=True, timeout=10, env=env, check=True,
    ).stdout.strip().splitlines()
    second = forge.create_draft_pr(
        remediation_id="rem_chaos_retry",
        worktree_dir=worktree,
        files=["app.py"],
        branch_name="aegis/fix-rem_chaos_retry",
        title="Fix synthetic issue",
        body="synthetic retry check",
    )
    commits_after = subprocess.run(
        ["git", "-C", str(worktree), "rev-list", "--count", "HEAD"],
        capture_output=True, text=True, timeout=10, env=env, check=True,
    ).stdout.strip()
    branches_after = subprocess.run(
        ["git", "-C", str(worktree), "for-each-ref", "--format=%(refname)", "refs/heads"],
        capture_output=True, text=True, timeout=10, env=env, check=True,
    ).stdout.strip().splitlines()
    local_ok = (
        first.get("commit") == second.get("commit")
        and second.get("replayed") is True
        and commits_before == commits_after
        and branches_before == branches_after
        and sorted(branches_after) == ["refs/heads/aegis/fix-rem_chaos_retry"]
        and first.get("draft") is True
        and second.get("draft") is True
        and first.get("merged") is False
        and second.get("merged") is False
        and first.get("pushed") is False
        and second.get("pushed") is False
    )

    store = Store(":memory:")
    try:
        ledger = SideEffectLedger(store)
        key = ledger.key("forge.publish", "rem_chaos_retry")
        calls = {"count": 0}

        def side_effect(result: dict) -> dict:
            calls["count"] += 1
            return result

        first_begin = ledger.begin(key, "forge.publish", tenant_id=TENANT, engagement_id=ENGAGEMENT, request_hash="sha256:req")
        if first_begin.get("replayed"):
            result = first_begin.get("result")
        else:
            result = side_effect({"pr_number": 7, "draft": True})
            ledger.complete(key, result)
        second_begin = ledger.begin(key, "forge.publish", tenant_id=TENANT, engagement_id=ENGAGEMENT, request_hash="sha256:req")
        if not second_begin.get("replayed"):
            result = side_effect({"pr_number": 8, "draft": True})
            ledger.complete(key, result)
        conflict_code = ""
        try:
            ledger.begin(key, "forge.publish", tenant_id=TENANT, engagement_id=ENGAGEMENT, request_hash="sha256:other")
        except ValueError as exc:
            conflict_code = str(exc)
        ledger_ok = (
            calls["count"] == 1
            and second_begin.get("replayed") is True
            and second_begin.get("result") == {"pr_number": 7, "draft": True}
            and conflict_code == "IDEMPOTENCY_KEY_REUSED"
        )
    finally:
        store.close()

    return {
        "passed": bool(local_ok and ledger_ok),
        "evidence": {
            "local_forge_same_commit": first.get("commit") == second.get("commit"),
            "local_forge_replayed": second.get("replayed") is True,
            "local_forge_branch_count": len(branches_after),
            "local_forge_commit_count_unchanged": commits_before == commits_after,
            "local_forge_draft": first.get("draft") is True and second.get("draft") is True,
            "local_forge_merged": bool(first.get("merged") or second.get("merged")),
            "ledger_backend": ledger.backend,
            "ledger_handler_calls": calls["count"],
            "ledger_replay_returned_first_result": second_begin.get("result") == {"pr_number": 7, "draft": True},
            "ledger_key_reuse_rejected": conflict_code == "IDEMPOTENCY_KEY_REUSED",
        },
    }


def run_chaos_drill() -> dict:
    """Run every scenario locally and return the JSON-serializable matrix."""
    commit, dirty = _git_info()
    scenarios: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="aegis-chaos-") as tmp:
        root = Path(tmp)
        runners: list[tuple[str, Callable[[Path], dict]]] = [
            (SCENARIOS[0], scenario_reclaim_storm),
            (SCENARIOS[1], scenario_stale_fence),
            (SCENARIOS[2], scenario_store_reopen),
            (SCENARIOS[3], scenario_clock_skew),
            (SCENARIOS[4], scenario_expired_approval),
            (SCENARIOS[5], scenario_backup_restore),
            (SCENARIOS[6], scenario_duplicate_remote_guard),
        ]
        for index, (name, runner) in enumerate(runners):
            start = time.perf_counter()
            try:
                result = runner(root)
            except Exception as exc:
                result = {"passed": False, "evidence": {"error": f"{type(exc).__name__}: {exc}"}}
            duration_ms = round((time.perf_counter() - start) * 1000.0, 3)
            scenarios.append({
                "name": name,
                "passed": bool(result.get("passed")),
                "duration_ms": duration_ms,
                "evidence": result.get("evidence") or {},
            })
    passed = sum(1 for item in scenarios if item["passed"])
    return {
        "contract": CONTRACT,
        "generated_at": _utc_now(),
        "git_commit": commit,
        "git_dirty": dirty,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "environment": {
            "backend": "local SQLite files and temporary directories",
            "network": "none (loopback/local only)",
            "external_services": "not used",
        },
        "unverified": [
            "PostgreSQL multi-worker queue/fencing and side-effect ledger",
            "Docker/Compose/kind deployment and backup/restore drills",
            "Remote GitHub draft-PR idempotency against a real test repository",
            "Live Neo4j/LLM provider/browser/tool binaries and GitHub Actions CI",
        ],
        "scenarios": scenarios,
        "summary": {
            "total": len(scenarios),
            "passed": passed,
            "failed": len(scenarios) - passed,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the AEGIS local chaos drill matrix (V2-15).")
    parser.add_argument("--out", help="path to write the JSON matrix (default: stdout)")
    parser.add_argument("--pretty", action="store_true", help="indent JSON output")
    args = parser.parse_args(argv)
    result = run_chaos_drill()
    text = json.dumps(result, ensure_ascii=False, indent=2 if args.pretty else None, sort_keys=True)
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0 if result["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
