"""SQLite persistence (default adapter): JSON documents, append-only events, budgets.

Documents live in one table keyed by (collection, obj_id).  Events and
decision rows are append-only and enforced by triggers / guards.  The database
file is a trusted boundary (see docs/THREAT_MODEL.md).  PostgreSQL is available
as an optional adapter in aegis/pgstore.py.
"""
from __future__ import annotations

import json
import os
import stat
import sqlite3
import threading
from pathlib import Path
from typing import Any, Callable

from .models import (
    Action,
    BudgetState,
    PolicyDecision,
    RunEvent,
    canonical_json,
    new_id,
    utc_now,
)

_APPEND_ONLY_COLLECTIONS = frozenset({"decisions", "audit_gaps"})
AUDIT_GAP_COLLECTION = "audit_gaps"
STORE_CAP_ATOMIC_CHANGE = "atomic_change"


def _append_only_error(collection: str) -> str:
    return "AUDIT_GAPS_APPEND_ONLY" if collection == "audit_gaps" else "DECISIONS_APPEND_ONLY"


class AuditWriteError(RuntimeError):
    """Raised when an event and its durable audit-gap marker both fail."""

    code = "AUDIT_WRITE_FAILED"


def record_audit_gap(
    store: Any,
    *,
    tenant_id: str,
    engagement_id: str,
    source: str,
    event_type: str,
    payload: dict,
    actor: Any,
    error: Exception,
    event_id: str = "",
) -> str | None:
    """Persist a durable marker for an event that could not be appended.

    Returns the marker id, or ``None`` when the marker itself cannot be
    written.  Callers must treat ``None`` as a fail-closed audit failure.
    """
    from .models import new_id, utc_now
    from .redaction import redact_structure, redact_text

    gap_id = new_id("auditgap")
    try:
        safe_error, _ = redact_text(f"{type(error).__name__}: {error}")
        marker = {
            "gap_id": gap_id,
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "source": source,
            "event_type": event_type,
            "failed_event_id": event_id,
            "payload": redact_structure(dict(payload or {})),
            "actor": redact_structure(actor) if isinstance(actor, dict) else str(actor or ""),
            "error": safe_error[:300],
            "degraded": True,
            "created_at": utc_now(),
        }
        store.put(
            AUDIT_GAP_COLLECTION,
            gap_id,
            marker,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )
    except Exception:
        return None
    return gap_id


def append_event_with_audit_gap(store: Any, event: RunEvent | dict, *, source: str) -> str | None:
    """Append an event, or persist a durable audit-gap marker on failure.

    Returns ``None`` on success and the gap marker id when the event failed but
    the marker was durably stored.  Raises :class:`AuditWriteError` when both
    the event and the marker fail (fail closed, never silently drop an event).
    """
    data = event.to_dict() if isinstance(event, RunEvent) else dict(event)
    try:
        store.append_event(event)
        return None
    except Exception as exc:
        gap_id = record_audit_gap(
            store,
            tenant_id=str(data.get("tenant_id") or ""),
            engagement_id=str(data.get("engagement_id") or ""),
            source=source,
            event_type=str(data.get("type") or "unknown"),
            payload=data.get("payload") if isinstance(data.get("payload"), dict) else {},
            actor=data.get("actor"),
            error=exc,
            event_id=str(data.get("event_id") or ""),
        )
        if gap_id is None:
            raise AuditWriteError(
                f"event {data.get('type', 'unknown')} failed and audit-gap marker was not durably written"
            ) from exc
        return gap_id


def audit_status(store: Any, *, tenant_id: str, engagement_id: str) -> dict:
    """Return durable audit-gap state for one tenant/engagement scope."""
    gaps = store.list(AUDIT_GAP_COLLECTION, tenant_id=tenant_id, engagement_id=engagement_id)
    gap_docs = [doc for doc in gaps if isinstance(doc, dict)]
    return {
        "audit_degraded": bool(gap_docs),
        "audit_gap_ids": [str(doc.get("gap_id") or "") for doc in gap_docs],
        "audit_gaps": gap_docs,
    }


class Store:
    """Thread-safe SQLite document and event store."""

    CAPABILITIES = frozenset({STORE_CAP_ATOMIC_CHANGE})

    def capabilities(self) -> frozenset[str]:
        """Advertise store guarantees callers may rely on."""
        return self.CAPABILITIES

    def __init__(self, path: str | Path):
        self._lock = threading.RLock()
        self.path = str(path)
        if self.path != ":memory:" and not self.path.startswith("file:"):
            target = Path(self.path)
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(target.parent, 0o700)
            except OSError:
                pass
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute("PRAGMA busy_timeout=10000")
        except sqlite3.DatabaseError:
            pass
        if self.path != ":memory:":
            try:
                self._conn.execute("PRAGMA journal_mode=WAL")
            except sqlite3.DatabaseError:
                pass
        self._init_schema()
        if self.path != ":memory:" and not self.path.startswith("file:"):
            for suffix in ("", "-wal", "-shm"):
                candidate = Path(self.path + suffix)
                try:
                    if candidate.exists():
                        os.chmod(candidate, 0o600)
                except OSError:
                    pass

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS documents (
                    collection TEXT NOT NULL,
                    obj_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT '',
                    engagement_id TEXT NOT NULL DEFAULT '',
                    json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (collection, obj_id)
                );
                CREATE INDEX IF NOT EXISTS idx_documents_collection
                    ON documents (collection, engagement_id, tenant_id);
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    engagement_id TEXT,
                    type TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_engagement ON events (engagement_id, seq);
                CREATE TRIGGER IF NOT EXISTS events_no_update
                    BEFORE UPDATE ON events
                    BEGIN
                        SELECT RAISE(ABORT, 'events are append-only');
                    END;
                CREATE TRIGGER IF NOT EXISTS events_no_delete
                    BEFORE DELETE ON events
                    BEGIN
                        SELECT RAISE(ABORT, 'events are append-only');
                    END;
                CREATE TRIGGER IF NOT EXISTS audit_gaps_no_update
                    BEFORE UPDATE ON documents
                    WHEN OLD.collection = 'audit_gaps'
                    BEGIN
                        SELECT RAISE(ABORT, 'audit_gaps are append-only');
                    END;
                CREATE TRIGGER IF NOT EXISTS audit_gaps_no_delete
                    BEFORE DELETE ON documents
                    WHEN OLD.collection = 'audit_gaps'
                    BEGIN
                        SELECT RAISE(ABORT, 'audit_gaps are append-only');
                    END;
                """
            )

    # -- documents ---------------------------------------------------------

    def put(
        self,
        collection: str,
        obj_id: str,
        data: dict,
        *,
        tenant_id: str = "",
        engagement_id: str = "",
    ) -> None:
        if not isinstance(collection, str) or not collection:
            raise ValueError("COLLECTION_REQUIRED")
        if not isinstance(obj_id, str) or not obj_id:
            raise ValueError("OBJ_ID_REQUIRED")
        if not isinstance(data, dict):
            raise TypeError("data must be a dict")
        payload = json.dumps(data, ensure_ascii=False, default=str)
        with self._lock:
            if collection in _APPEND_ONLY_COLLECTIONS:
                existing = self._conn.execute(
                    "SELECT 1 FROM documents WHERE collection = ? AND obj_id = ?",
                    (collection, obj_id),
                ).fetchone()
                if existing is not None:
                    raise ValueError(_append_only_error(collection))
                self._conn.execute(
                    "INSERT INTO documents (collection, obj_id, tenant_id, engagement_id, json, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (collection, obj_id, tenant_id, engagement_id, payload, utc_now()),
                )
                return
            self._conn.execute(
                "INSERT INTO documents (collection, obj_id, tenant_id, engagement_id, json, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(collection, obj_id) DO UPDATE SET "
                "tenant_id = excluded.tenant_id, engagement_id = excluded.engagement_id, "
                "json = excluded.json, updated_at = excluded.updated_at",
                (collection, obj_id, tenant_id, engagement_id, payload, utc_now()),
            )

    def get(self, collection: str, obj_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT json FROM documents WHERE collection = ? AND obj_id = ?",
                (collection, obj_id),
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["json"])

    def delete(self, collection: str, obj_id: str) -> None:
        if collection in _APPEND_ONLY_COLLECTIONS:
            raise ValueError(_append_only_error(collection))
        with self._lock:
            self._conn.execute(
                "DELETE FROM documents WHERE collection = ? AND obj_id = ?",
                (collection, obj_id),
            )

    def atomic_change(
        self,
        collection: str,
        choose: Callable[[list[dict]], tuple[str, dict, str, str] | None],
    ) -> dict | None:
        """Atomically read a collection, choose one document, and persist it.

        Runs under ``BEGIN IMMEDIATE`` so concurrent threads and processes sharing
        the SQLite file serialize their read-modify-write.  ``choose`` receives all
        documents in the collection (insertion order) and must return
        ``(obj_id, data, tenant_id, engagement_id)`` or ``None`` for no change.
        """
        if not isinstance(collection, str) or not collection:
            raise ValueError("COLLECTION_REQUIRED")
        if collection in _APPEND_ONLY_COLLECTIONS:
            raise ValueError(_append_only_error(collection))
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute(
                    "SELECT json FROM documents WHERE collection = ? ORDER BY rowid",
                    (collection,),
                ).fetchall()
                docs = [json.loads(row["json"]) for row in rows]
                change = choose(docs)
                if change is None:
                    self._conn.execute("ROLLBACK")
                    return None
                obj_id, data, tenant_id, engagement_id = change
                if not isinstance(obj_id, str) or not obj_id:
                    raise ValueError("OBJ_ID_REQUIRED")
                if not isinstance(data, dict):
                    raise TypeError("data must be a dict")
                payload = json.dumps(data, ensure_ascii=False, default=str)
                self._conn.execute(
                    "INSERT INTO documents (collection, obj_id, tenant_id, engagement_id, json, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(collection, obj_id) DO UPDATE SET "
                    "tenant_id = excluded.tenant_id, engagement_id = excluded.engagement_id, "
                    "json = excluded.json, updated_at = excluded.updated_at",
                    (collection, obj_id, tenant_id, engagement_id, payload, utc_now()),
                )
                self._conn.execute("COMMIT")
                return data
            except Exception:
                try:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def list(
        self,
        collection: str,
        *,
        tenant_id: str | None = None,
        engagement_id: str | None = None,
        predicate: Callable[[dict], bool] | None = None,
    ) -> list[dict]:
        sql = "SELECT json FROM documents WHERE collection = ?"
        args: list = [collection]
        if tenant_id is not None:
            sql += " AND tenant_id = ?"
            args.append(tenant_id)
        if engagement_id is not None:
            sql += " AND engagement_id = ?"
            args.append(engagement_id)
        sql += " ORDER BY rowid"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        items = [json.loads(row["json"]) for row in rows]
        if predicate is not None:
            items = [item for item in items if predicate(item)]
        return items

    # -- events ------------------------------------------------------------

    def append_event(self, event: RunEvent | dict) -> None:
        if isinstance(event, RunEvent):
            data = event.to_dict()
        elif isinstance(event, dict):
            data = dict(event)
        else:
            raise TypeError("event must be a RunEvent or dict")
        if not data.get("event_id"):
            data["event_id"] = new_id("evt")
        if not data.get("type"):
            raise ValueError("EVENT_TYPE_REQUIRED")
        if not data.get("occurred_at"):
            data["occurred_at"] = utc_now()
        engagement_id = data.get("engagement_id")
        type_ = data.get("type")
        payload = json.dumps(data, ensure_ascii=False, default=str)
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO events (event_id, engagement_id, type, occurred_at, json) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (data["event_id"], engagement_id, type_, data["occurred_at"], payload),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("DUPLICATE_EVENT") from exc

    def events(self, engagement_id: str | None = None, type: str | None = None) -> list[dict]:
        sql = "SELECT json FROM events"
        clauses: list[str] = []
        args: list = []
        if engagement_id is not None:
            clauses.append("engagement_id = ?")
            args.append(engagement_id)
        if type is not None:
            clauses.append("type = ?")
            args.append(type)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY seq"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [json.loads(row["json"]) for row in rows]

    # -- decisions ---------------------------------------------------------

    def record_decision(self, decision: PolicyDecision, *, action: Action, trace_id: str = "") -> None:
        """Append a decision document and its event atomically.

        Raises if the action id already has a decision (append-only).
        """
        decision_doc = decision.to_dict()
        event = RunEvent(
            event_id=new_id("evt"),
            engagement_id=action.engagement_id,
            tenant_id=action.tenant_id,
            type="action.decision.recorded",
            occurred_at=decision.decided_at or utc_now(),
            objective_id=action.objective_id,
            intent_id=action.intent_id,
            action_id=action.id,
            actor={"kind": "policy", "id": decision.policy_version},
            trace_id=trace_id,
            payload={
                "decision": decision.decision,
                "reason_codes": list(decision.reason_codes),
                "action_hash": decision.action_hash,
                "roe_revision": decision.roe_revision,
                "policy_version": decision.policy_version,
                "trace_id": trace_id,
                "actor": action.actor,
                "tool": action.tool,
                "tool_version": decision.detail.get("tool_version") if isinstance(decision.detail, dict) else None,
                "target": decision.detail.get("target") if isinstance(decision.detail, dict) else {},
            },
        )
        event_doc = event.to_dict()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT 1 FROM documents WHERE collection = 'decisions' AND obj_id = ?",
                    (action.id,),
                ).fetchone()
                if existing is not None:
                    raise ValueError("DECISIONS_APPEND_ONLY")
                self._conn.execute(
                    "INSERT INTO documents (collection, obj_id, tenant_id, engagement_id, json, updated_at) "
                    "VALUES ('decisions', ?, ?, ?, ?, ?)",
                    (
                        action.id,
                        action.tenant_id,
                        action.engagement_id,
                        json.dumps(decision_doc, ensure_ascii=False, default=str),
                        event_doc["occurred_at"],
                    ),
                )
                self._conn.execute(
                    "INSERT INTO events (event_id, engagement_id, type, occurred_at, json) VALUES (?, ?, ?, ?, ?)",
                    (
                        event_doc["event_id"],
                        event_doc["engagement_id"],
                        event_doc["type"],
                        event_doc["occurred_at"],
                        json.dumps(event_doc, ensure_ascii=False, default=str),
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    # -- budgets -----------------------------------------------------------

    def load_budget(self, engagement_id: str) -> BudgetState:
        doc = self.get("runs", f"budget:{engagement_id}")
        if doc is None:
            return BudgetState()
        return BudgetState.from_dict(doc)

    def save_budget(self, engagement_id: str, budget: BudgetState) -> None:
        self.put("runs", f"budget:{engagement_id}", budget.to_dict())

    # -- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
