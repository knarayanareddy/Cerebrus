"""Durable intent frontier with leases, fencing and dependency gating (V2-07/V2-08).

All lease authority lives in the store: there is no in-memory lease state, so a
worker crash or process restart resumes from persisted intent documents.  A claim
increments a monotonic ``fence_token``; complete/fail/release calls from a stale
owner are rejected with ``STALE_FENCE`` and write nothing.
"""
from __future__ import annotations

import threading
from typing import Any, Callable

from aegis.models import (
    GOAL_STATUSES,
    INTENT_STATUSES,
    Intent,
    RunEvent,
    new_id,
    parse_ts,
    utc_now,
)

# Claim selection must be atomic across threads sharing one store in a process.
# The SQLite store itself is thread-safe; this lock covers read-modify-write of
# intent documents between Frontier instances.
_FRONTIER_LOCK = threading.RLock()


class FrontierError(RuntimeError):
    """Frontier failure with a stable code."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = str(code)
        self.message = str(message) if message else self.code
        super().__init__(f"{self.code}: {self.message}")


def _require_text(value: Any, code: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FrontierError(code, f"{field} must be a non-empty string")
    return value


class Frontier:
    """Persisted intent queue: add, claim, heartbeat, complete, fail, release."""

    def __init__(
        self,
        store: Any,
        *,
        now_fn: Callable[[], Any] | None = None,
        lease_seconds: float = 60.0,
        max_attempts: int = 3,
    ) -> None:
        if store is None or not hasattr(store, "put") or not hasattr(store, "get"):
            raise FrontierError("STORE_REQUIRED", "a document store is required")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, (int, float)) or lease_seconds <= 0:
            raise FrontierError("INVALID_LEASE", "lease_seconds must be positive")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
            raise FrontierError("INVALID_MAX_ATTEMPTS", "max_attempts must be >= 1")
        self.store = store
        self.now_fn = now_fn
        self.lease_seconds = float(lease_seconds)
        self.max_attempts = int(max_attempts)

    # -- time ----------------------------------------------------------------

    def _now_epoch(self) -> float:
        if self.now_fn is None:
            import time

            return time.time()
        value = self.now_fn()
        if isinstance(value, bool):
            raise FrontierError("INVALID_CLOCK", "now_fn must return epoch seconds or ISO time")
        if isinstance(value, (int, float)):
            return float(value)
        if isinstance(value, str):
            try:
                return parse_ts(value).timestamp()
            except ValueError:
                raise FrontierError("INVALID_CLOCK", "now_fn returned an invalid timestamp") from None
        raise FrontierError("INVALID_CLOCK", "now_fn must return epoch seconds or ISO time")

    @staticmethod
    def _iso(epoch: float) -> str:
        from datetime import datetime, timezone

        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    def _event(self, event_type: str, intent: dict, payload: dict) -> None:
        try:
            self.store.append_event(
                RunEvent(
                    event_id=new_id("evt"),
                    engagement_id=str(intent.get("engagement_id", "")),
                    tenant_id=str(intent.get("tenant_id", "default")),
                    type=event_type,
                    occurred_at=utc_now(),
                    intent_id=str(intent.get("intent_id", "")),
                    actor={"kind": "system", "id": "aegis-frontier"},
                    payload=payload,
                )
            )
        except Exception:
            # Event logging is auxiliary; state transitions are already durable.
            pass

    # -- helpers -------------------------------------------------------------

    def get(self, intent_id: str, *, tenant_id: str | None = None, engagement_id: str | None = None) -> dict | None:
        if not isinstance(intent_id, str) or not intent_id:
            return None
        doc = self.store.get("intents", intent_id)
        if not isinstance(doc, dict):
            return None
        if tenant_id is not None and doc.get("tenant_id") != tenant_id:
            return None
        if engagement_id is not None and doc.get("engagement_id") != engagement_id:
            return None
        return doc

    def _put(self, doc: dict) -> None:
        self.store.put(
            "intents",
            doc["intent_id"],
            doc,
            tenant_id=doc.get("tenant_id", "default"),
            engagement_id=doc.get("engagement_id", ""),
        )

    def _list(self, tenant_id: str, engagement_id: str, goal_id: str | None = None) -> list[dict]:
        docs = self.store.list("intents", tenant_id=tenant_id, engagement_id=engagement_id)
        out = [
            doc for doc in docs
            if isinstance(doc, dict)
            and doc.get("tenant_id") == tenant_id
            and doc.get("engagement_id") == engagement_id
        ]
        if goal_id is not None:
            out = [doc for doc in out if doc.get("goal_id") == goal_id]
        return out

    def _atomic_change(self, collection: str, choose: Callable[[list[dict]], tuple[str, dict, str, str] | None]) -> dict | None:
        """Run a store-level atomic read-modify-write when the store supports it."""
        atomic = getattr(self.store, "atomic_change", None)
        if callable(atomic):
            return atomic(collection, choose)
        # Fallback for stores without a transaction primitive (single process).
        with _FRONTIER_LOCK:
            change = choose([d for d in self.store.list(collection) if isinstance(d, dict)])
            if change is None:
                return None
            obj_id, data, tenant_id, engagement_id = change
            self.store.put(collection, obj_id, data, tenant_id=tenant_id, engagement_id=engagement_id)
            return data

    # -- execution idempotency records ---------------------------------------

    def load_execution(self, intent_id: str, *, tenant_id: str | None = None,
                       engagement_id: str | None = None) -> dict | None:
        """Return the durable execution record for an intent, if one exists."""
        if not isinstance(intent_id, str) or not intent_id:
            return None
        doc = self.store.get("intent_executions", intent_id)
        if not isinstance(doc, dict):
            return None
        if tenant_id is not None and doc.get("tenant_id") != tenant_id:
            return None
        if engagement_id is not None and doc.get("engagement_id") != engagement_id:
            return None
        return doc

    def record_execution(self, intent_id: str, *, worker_id: str, fence_token: int,
                         result: dict, tenant_id: str, engagement_id: str) -> dict:
        """Persist the handler result once so a reclaimed intent is not re-run."""
        _require_text(intent_id, "INTENT_REQUIRED", "intent_id")
        _require_text(worker_id, "WORKER_REQUIRED", "worker_id")
        _require_text(tenant_id, "TENANT_REQUIRED", "tenant_id")
        _require_text(engagement_id, "ENGAGEMENT_REQUIRED", "engagement_id")
        if isinstance(fence_token, bool) or not isinstance(fence_token, int):
            raise FrontierError("STALE_FENCE", "fence_token must be an integer")
        if not isinstance(result, dict):
            raise FrontierError("INVALID_RESULT", "result must be an object")
        now = utc_now()

        def choose(docs: list[dict]) -> tuple[str, dict, str, str] | None:
            for doc in docs:
                if not isinstance(doc, dict) or doc.get("intent_id") != intent_id:
                    continue
                if doc.get("tenant_id") != tenant_id or doc.get("engagement_id") != engagement_id:
                    continue
                existing_token = int(doc.get("fence_token", 0) or 0)
                if existing_token >= int(fence_token):
                    return None
                break
            new_doc = {
                "intent_id": intent_id,
                "tenant_id": tenant_id,
                "engagement_id": engagement_id,
                "worker_id": worker_id,
                "fence_token": int(fence_token),
                "result": result,
                "created_at": now,
            }
            return (intent_id, new_doc, tenant_id, engagement_id)

        written = self._atomic_change("intent_executions", choose)
        if written is None:
            existing = self.load_execution(intent_id, tenant_id=tenant_id, engagement_id=engagement_id)
            if existing is not None:
                return existing
            raise FrontierError("STALE_FENCE", "execution already recorded by a newer attempt")
        return written

    # -- API -----------------------------------------------------------------

    def add_intent(
        self,
        *,
        goal_id: str,
        tenant_id: str,
        engagement_id: str,
        kind: str,
        tool: str = "",
        description: str = "",
        parameters: dict | None = None,
        depends_on: list[str] | None = None,
        priority: int = 0,
        max_attempts: int | None = None,
        intent_id: str | None = None,
        objective_id: str = "",
    ) -> dict:
        _require_text(goal_id, "GOAL_REQUIRED", "goal_id")
        _require_text(tenant_id, "TENANT_REQUIRED", "tenant_id")
        _require_text(engagement_id, "ENGAGEMENT_REQUIRED", "engagement_id")
        _require_text(kind, "KIND_REQUIRED", "kind")
        if parameters is not None and not isinstance(parameters, dict):
            raise FrontierError("INVALID_PARAMETERS", "parameters must be an object")
        if depends_on is None:
            depends_on = []
        if not isinstance(depends_on, (list, tuple)) or not all(isinstance(d, str) and d for d in depends_on):
            raise FrontierError("INVALID_DEPENDENCIES", "depends_on must be a list of intent ids")
        if isinstance(priority, bool) or not isinstance(priority, int):
            raise FrontierError("INVALID_PRIORITY", "priority must be an integer")
        attempts_cap = self.max_attempts if max_attempts is None else max_attempts
        if isinstance(attempts_cap, bool) or not isinstance(attempts_cap, int) or attempts_cap < 1:
            raise FrontierError("INVALID_MAX_ATTEMPTS", "max_attempts must be >= 1")
        if intent_id is not None and (not isinstance(intent_id, str) or not intent_id):
            raise FrontierError("INVALID_INTENT_ID", "intent_id must be a non-empty string")
        if intent_id is None:
            intent_id = new_id("int")
        normalized_deps: list[str] = []
        for dep in depends_on:
            if dep == intent_id:
                raise FrontierError("DEPENDENCY_CYCLE", "intent cannot depend on itself")
            if dep not in normalized_deps:
                normalized_deps.append(dep)
        now = utc_now()
        intent = Intent(
            intent_id=intent_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            objective_id=objective_id,
            tool=tool,
            description=description,
            status="PENDING",
            created_at=now,
            goal_id=goal_id,
            kind=kind,
            parameters=dict(parameters or {}),
            depends_on=normalized_deps,
            fence_token=0,
            attempts=0,
            max_attempts=int(attempts_cap),
            priority=int(priority),
            updated_at=now,
        )
        doc = intent.to_dict()

        def choose(docs: list[dict]) -> tuple[str, dict, str, str]:
            by_id = {str(d.get("intent_id")): d for d in docs if isinstance(d, dict)}
            if intent_id in by_id:
                raise FrontierError("INTENT_EXISTS", f"intent already exists: {intent_id}")
            for dep in normalized_deps:
                dep_doc = by_id.get(dep)
                if (
                    dep_doc is None
                    or dep_doc.get("tenant_id") != tenant_id
                    or dep_doc.get("engagement_id") != engagement_id
                ):
                    raise FrontierError("DEPENDENCY_NOT_FOUND", f"dependency not found in scope: {dep}")
            return (intent_id, doc, tenant_id, engagement_id)

        self._atomic_change("intents", choose)
        self._event(
            "intent.created",
            doc,
            {"intent_id": intent_id, "goal_id": goal_id, "kind": kind, "depends_on": list(normalized_deps)},
        )
        return doc

    def _claimable(self, doc: dict, by_id: dict[str, dict], now_epoch: float) -> bool:
        status = doc.get("status")
        attempts = int(doc.get("attempts", 0) or 0)
        max_attempts = int(doc.get("max_attempts", self.max_attempts) or self.max_attempts)
        if attempts >= max_attempts:
            return False
        if status == "PENDING":
            for dep in doc.get("depends_on") or []:
                dep_doc = by_id.get(str(dep))
                if dep_doc is None or dep_doc.get("status") != "COMPLETED":
                    return False
            return True
        if status in ("CLAIMED", "RUNNING"):
            expires = doc.get("lease_expires_at")
            if not isinstance(expires, str) or not expires:
                return True
            try:
                return parse_ts(expires).timestamp() <= now_epoch
            except ValueError:
                # A malformed lease is treated as expired so recovery is possible.
                return True
        return False

    def claim(self, worker_id: str, *, tenant_id: str, engagement_id: str) -> dict | None:
        _require_text(worker_id, "WORKER_REQUIRED", "worker_id")
        _require_text(tenant_id, "TENANT_REQUIRED", "tenant_id")
        _require_text(engagement_id, "ENGAGEMENT_REQUIRED", "engagement_id")
        now_epoch = self._now_epoch()
        lease_expires = self._iso(now_epoch + self.lease_seconds)
        now_iso = utc_now()

        def choose(docs: list[dict]) -> tuple[str, dict, str, str] | None:
            scoped = [
                doc for doc in docs
                if isinstance(doc, dict)
                and doc.get("tenant_id") == tenant_id
                and doc.get("engagement_id") == engagement_id
            ]
            by_id = {str(doc.get("intent_id")): doc for doc in scoped}
            ordered = sorted(
                scoped,
                key=lambda d: (
                    -int(d.get("priority", 0) or 0),
                    str(d.get("created_at", "")),
                    str(d.get("intent_id", "")),
                ),
            )
            for doc in ordered:
                if not self._claimable(doc, by_id, now_epoch):
                    continue
                new_doc = dict(doc)
                new_doc["attempts"] = int(doc.get("attempts", 0) or 0) + 1
                new_doc["fence_token"] = int(doc.get("fence_token", 0) or 0) + 1
                new_doc["lease_owner"] = worker_id
                new_doc["lease_expires_at"] = lease_expires
                new_doc["status"] = "CLAIMED"
                new_doc["updated_at"] = now_iso
                return (str(new_doc["intent_id"]), new_doc, tenant_id, engagement_id)
            return None

        doc = self._atomic_change("intents", choose)
        if doc is None:
            return None
        self._event(
            "intent.claimed",
            doc,
            {
                "intent_id": doc["intent_id"],
                "worker_id": worker_id,
                "fence_token": doc["fence_token"],
                "attempt": doc["attempts"],
            },
        )
        return doc

    def _check_current(self, doc: dict | None, worker_id: str, fence_token: int, now_epoch: float) -> dict:
        if isinstance(fence_token, bool) or not isinstance(fence_token, int):
            raise FrontierError("STALE_FENCE", "fence_token must be an integer")
        if doc is None:
            raise FrontierError("INTENT_NOT_FOUND", "intent not found")
        if doc.get("status") not in ("CLAIMED", "RUNNING"):
            raise FrontierError("STALE_FENCE", "intent is not actively claimed")
        if doc.get("lease_owner") != worker_id or int(doc.get("fence_token", 0) or 0) != fence_token:
            raise FrontierError("STALE_FENCE", "worker no longer owns this intent")
        expires = doc.get("lease_expires_at")
        if isinstance(expires, str) and expires:
            try:
                if parse_ts(expires).timestamp() <= now_epoch:
                    raise FrontierError("STALE_FENCE", "lease has expired")
            except ValueError:
                raise FrontierError("STALE_FENCE", "lease timestamp is invalid") from None
        return doc

    def _find_scoped(self, docs: list[dict], intent_id: str, tenant_id: str | None, engagement_id: str | None) -> dict | None:
        for doc in docs:
            if not isinstance(doc, dict) or doc.get("intent_id") != intent_id:
                continue
            if tenant_id is not None and doc.get("tenant_id") != tenant_id:
                continue
            if engagement_id is not None and doc.get("engagement_id") != engagement_id:
                continue
            return doc
        return None

    def _require_current(self, intent_id: str, worker_id: str, fence_token: int, tenant_id: str | None, engagement_id: str | None) -> dict:
        doc = self.get(intent_id, tenant_id=tenant_id, engagement_id=engagement_id)
        return self._check_current(doc, worker_id, fence_token, self._now_epoch())

    def heartbeat(self, intent_id: str, worker_id: str, fence_token: int) -> dict:
        now_epoch = self._now_epoch()
        lease_expires = self._iso(now_epoch + self.lease_seconds)
        now_iso = utc_now()

        def choose(docs: list[dict]) -> tuple[str, dict, str, str]:
            current = self._find_scoped(docs, intent_id, None, None)
            current = self._check_current(current, worker_id, fence_token, now_epoch)
            doc = dict(current)
            doc["lease_expires_at"] = lease_expires
            doc["updated_at"] = now_iso
            return (intent_id, doc, str(doc.get("tenant_id", "")), str(doc.get("engagement_id", "")))

        return self._atomic_change("intents", choose)  # type: ignore[return-value]

    def _finish(self, intent_id: str, worker_id: str, fence_token: int, status: str, *, tenant_id: str | None = None, engagement_id: str | None = None, result: Any = None, reason: str = "", event_type: str) -> dict:
        now_epoch = self._now_epoch()
        now_iso = utc_now()

        def choose(docs: list[dict]) -> tuple[str, dict, str, str]:
            current = self._find_scoped(docs, intent_id, tenant_id, engagement_id)
            current = self._check_current(current, worker_id, fence_token, now_epoch)
            doc = dict(current)
            doc["status"] = status
            doc["lease_owner"] = None
            doc["lease_expires_at"] = None
            doc["updated_at"] = now_iso
            if result is not None:
                doc["result"] = result
            if reason:
                doc["reason"] = reason
            return (intent_id, doc, str(doc.get("tenant_id", "")), str(doc.get("engagement_id", "")))

        doc = self._atomic_change("intents", choose)
        if doc is None:
            raise FrontierError("STALE_FENCE", "worker no longer owns this intent")
        self._event(
            event_type,
            doc,
            {
                "intent_id": intent_id,
                "worker_id": worker_id,
                "fence_token": fence_token,
                "status": status,
                "reason": reason,
            },
        )
        return doc

    def complete(self, intent_id: str, worker_id: str, fence_token: int, result: Any = None, *, tenant_id: str | None = None, engagement_id: str | None = None) -> dict:
        return self._finish(
            intent_id, worker_id, fence_token, "COMPLETED",
            tenant_id=tenant_id, engagement_id=engagement_id, result=result, event_type="intent.completed",
        )

    def fail(self, intent_id: str, worker_id: str, fence_token: int, reason: str = "", result: Any = None, *, tenant_id: str | None = None, engagement_id: str | None = None) -> dict:
        return self._finish(
            intent_id, worker_id, fence_token, "FAILED",
            tenant_id=tenant_id, engagement_id=engagement_id, result=result, reason=str(reason), event_type="intent.failed",
        )

    def release(self, intent_id: str, worker_id: str, fence_token: int, *, tenant_id: str | None = None, engagement_id: str | None = None) -> dict:
        now_epoch = self._now_epoch()
        now_iso = utc_now()

        def choose(docs: list[dict]) -> tuple[str, dict, str, str]:
            current = self._find_scoped(docs, intent_id, tenant_id, engagement_id)
            current = self._check_current(current, worker_id, fence_token, now_epoch)
            doc = dict(current)
            doc["status"] = "PENDING"
            doc["lease_owner"] = None
            doc["lease_expires_at"] = None
            doc["updated_at"] = now_iso
            return (intent_id, doc, str(doc.get("tenant_id", "")), str(doc.get("engagement_id", "")))

        doc = self._atomic_change("intents", choose)
        if doc is None:
            raise FrontierError("STALE_FENCE", "worker no longer owns this intent")
        self._event(
            "intent.released",
            doc,
            {"intent_id": intent_id, "worker_id": worker_id, "fence_token": fence_token},
        )
        return doc

    def summary(self, tenant_id: str, engagement_id: str) -> dict:
        _require_text(tenant_id, "TENANT_REQUIRED", "tenant_id")
        _require_text(engagement_id, "ENGAGEMENT_REQUIRED", "engagement_id")
        with _FRONTIER_LOCK:
            now_epoch = self._now_epoch()
            docs = self._list(tenant_id, engagement_id)
            by_id = {str(doc.get("intent_id")): doc for doc in docs}
            counts = {status: 0 for status in INTENT_STATUSES}
            blocked: list[dict] = []
            for doc in docs:
                status = str(doc.get("status", "PENDING"))
                if status in counts:
                    counts[status] += 1
                else:
                    counts[status] = 1
                attempts = int(doc.get("attempts", 0) or 0)
                max_attempts = int(doc.get("max_attempts", self.max_attempts) or self.max_attempts)
                if status == "PENDING":
                    failed_deps = [
                        str(dep) for dep in (doc.get("depends_on") or [])
                        if str(dep) not in by_id or by_id[str(dep)].get("status") != "COMPLETED"
                    ]
                    if attempts >= max_attempts:
                        blocked.append({"intent_id": doc.get("intent_id"), "reason": "MAX_ATTEMPTS"})
                    elif failed_deps:
                        # Only blocked when a dependency is permanently failed/cancelled.
                        permanent = [
                            dep for dep in failed_deps
                            if dep not in by_id or by_id[dep].get("status") in ("FAILED", "CANCELLED")
                        ]
                        if permanent:
                            blocked.append({
                                "intent_id": doc.get("intent_id"),
                                "reason": "DEPENDENCY_FAILED",
                                "depends_on": permanent,
                            })
                elif status in ("CLAIMED", "RUNNING"):
                    if attempts >= max_attempts and not self._claimable(doc, by_id, now_epoch):
                        expires = doc.get("lease_expires_at")
                        try:
                            expired = not isinstance(expires, str) or parse_ts(expires).timestamp() <= now_epoch
                        except ValueError:
                            expired = True
                        if expired:
                            blocked.append({"intent_id": doc.get("intent_id"), "reason": "MAX_ATTEMPTS"})
            return {
                "tenant_id": tenant_id,
                "engagement_id": engagement_id,
                "counts": counts,
                "total": len(docs),
                "blocked": blocked,
            }

    def intent_graph(self, tenant_id: str, engagement_id: str, goal_id: str | None = None) -> dict:
        """Deterministic snapshot of intents and dependency edges for one scope."""
        with _FRONTIER_LOCK:
            docs = self._list(tenant_id, engagement_id, goal_id=goal_id)
            # Stable sort preserves insertion order when timestamps tie.
            docs = sorted(docs, key=lambda d: str(d.get("created_at", "")))
            edges: list[dict] = []
            for doc in docs:
                for dep in doc.get("depends_on") or []:
                    edges.append({"from": str(dep), "to": str(doc.get("intent_id")), "type": "DEPENDS_ON"})
            return {
                "tenant_id": tenant_id,
                "engagement_id": engagement_id,
                "goal_id": goal_id or "",
                "nodes": [
                    {
                        "intent_id": doc.get("intent_id"),
                        "kind": doc.get("kind"),
                        "tool": doc.get("tool"),
                        "status": doc.get("status"),
                        "depends_on": list(doc.get("depends_on") or []),
                        "priority": doc.get("priority", 0),
                    }
                    for doc in docs
                ],
                "edges": edges,
            }


__all__ = ["Frontier", "FrontierError"]
