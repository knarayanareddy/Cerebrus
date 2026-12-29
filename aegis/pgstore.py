"""PostgreSQL persistence backend for AEGIS v1.0.

Matches the ``aegis.store.Store`` document/event API and adds an atomic approval
consume, a job queue with ``FOR UPDATE SKIP LOCKED``, and the transactional outbox
created by the ``events_outbox`` trigger from ``migrations/0001_init.sql``.

``psycopg`` is imported lazily: importing this module works without it, and
constructing :class:`PostgresStore` without ``psycopg`` raises
:class:`StoreUnavailable` with code ``PSYCOPG_REQUIRED`` (fail closed).
"""
from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .models import (
    Action,
    BudgetState,
    PolicyDecision,
    RunEvent,
    new_id,
    parse_ts,
    utc_now,
)

_APPEND_ONLY_COLLECTIONS = frozenset({"decisions"})
_JOB_STATUSES = frozenset({"DONE", "FAILED", "CANCELLED"})
_MIGRATION_VERSION = "0001"
_MIGRATION_PATH = Path(__file__).resolve().parent.parent / "migrations" / "0001_init.sql"
_SCHEMA_LOCK_KEY = 741103001
_ENSURED: set[str] = set()
_ENSURED_LOCK = threading.Lock()


class StoreUnavailable(RuntimeError):
    """Raised when the PostgreSQL backend cannot be used."""

    def __init__(self, code: str, message: str | None = None):
        self.code = code
        super().__init__(message or code)


def _iso(value: Any) -> str:
    """Render a timestamptz value as an ISO-8601 UTC string."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return str(value)


def split_sql_statements(sql: str) -> list[str]:
    """Split a SQL script into statements, respecting quotes and dollar quotes."""
    statements: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(sql)
    in_single = False
    in_double = False
    dollar_tag: str | None = None
    in_line_comment = False
    in_block_comment = False
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if in_line_comment:
            buf.append(ch)
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            buf.append(ch)
            if ch == "*" and nxt == "/":
                buf.append(nxt)
                i += 2
                in_block_comment = False
            else:
                i += 1
            continue
        if dollar_tag is not None:
            if sql.startswith(dollar_tag, i):
                buf.append(dollar_tag)
                i += len(dollar_tag)
                dollar_tag = None
            else:
                buf.append(ch)
                i += 1
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                if nxt == "'":
                    buf.append(nxt)
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == '"':
                if nxt == '"':
                    buf.append(nxt)
                    i += 2
                    continue
                in_double = False
            i += 1
            continue
        if ch == "-" and nxt == "-":
            buf.append(ch)
            buf.append(nxt)
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            buf.append(ch)
            buf.append(nxt)
            in_block_comment = True
            i += 2
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "$":
            match = re.match(r"\$[A-Za-z_]*\$", sql[i:])
            if match:
                dollar_tag = match.group(0)
                buf.append(dollar_tag)
                i += len(dollar_tag)
                continue
        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


def _json_dumps(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, default=str)


class PostgresStore:
    """PostgreSQL document/event store compatible with ``aegis.store.Store``."""

    def __init__(self, dsn: str, *, connect_kwargs: dict | None = None):
        if not isinstance(dsn, str) or not dsn.strip():
            raise ValueError("DSN_REQUIRED")
        try:
            import psycopg
            from psycopg import errors as pg_errors
        except Exception as exc:  # pragma: no cover - exercised only without psycopg
            raise StoreUnavailable(
                "PSYCOPG_REQUIRED", "PostgreSQL backend requires the optional 'psycopg' package"
            ) from exc
        self._psycopg = psycopg
        self._errors = pg_errors
        self.dsn = dsn
        self._lock = threading.RLock()
        kwargs = dict(connect_kwargs or {})
        kwargs.setdefault("autocommit", True)
        try:
            self._conn = psycopg.connect(dsn, **kwargs)
        except Exception as exc:
            raise StoreUnavailable("PG_CONNECT_FAILED", f"cannot connect to PostgreSQL: {type(exc).__name__}") from exc
        try:
            self._ensure_schema()
        except Exception:
            try:
                self._conn.close()
            except Exception:
                pass
            raise

    # -- schema ------------------------------------------------------------

    def _ensure_schema(self) -> None:
        with _ENSURED_LOCK:
            if self.dsn in _ENSURED:
                return
        sql_path = _MIGRATION_PATH
        if not sql_path.is_file():
            raise StoreUnavailable("MIGRATION_MISSING", "migrations/0001_init.sql is missing")
        sql = sql_path.read_text(encoding="utf-8")
        statements = split_sql_statements(sql)
        with self._lock:
            with self._conn.transaction():
                self._conn.execute("SELECT pg_advisory_xact_lock(%s)", (_SCHEMA_LOCK_KEY,))
                applied = False
                # to_regclass never errors when the table is absent, so the
                # transaction stays usable on a fresh database.
                reg = self._conn.execute(
                    "SELECT to_regclass('schema_migrations')"
                ).fetchone()
                if reg is not None and reg[0] is not None:
                    row = self._conn.execute(
                        "SELECT 1 FROM schema_migrations WHERE version = %s",
                        (_MIGRATION_VERSION,),
                    ).fetchone()
                    applied = row is not None
                if not applied:
                    for stmt in statements:
                        self._conn.execute(stmt)
                else:
                    # Schema already recorded; still verify the core table exists.
                    self._conn.execute("SELECT 1 FROM documents LIMIT 1").fetchone()
                    # Idempotent upgrade for databases created before job leases.
                    self._conn.execute(
                        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS lease_expires_at timestamptz"
                    )
        with _ENSURED_LOCK:
            _ENSURED.add(self.dsn)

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
        payload = _json_dumps(data)
        with self._lock:
            if collection in _APPEND_ONLY_COLLECTIONS:
                try:
                    self._conn.execute(
                        "INSERT INTO documents (collection, obj_id, tenant_id, engagement_id, json, updated_at) "
                        "VALUES (%s, %s, %s, %s, %s::jsonb, now())",
                        (collection, obj_id, tenant_id, engagement_id, payload),
                    )
                except self._errors.UniqueViolation as exc:
                    raise ValueError("DECISIONS_APPEND_ONLY") from exc
                except self._errors.RaiseException as exc:
                    raise ValueError("DECISIONS_APPEND_ONLY") from exc
                return
            self._conn.execute(
                "INSERT INTO documents (collection, obj_id, tenant_id, engagement_id, json, updated_at) "
                "VALUES (%s, %s, %s, %s, %s::jsonb, now()) "
                "ON CONFLICT (collection, obj_id) DO UPDATE SET "
                "tenant_id = EXCLUDED.tenant_id, engagement_id = EXCLUDED.engagement_id, "
                "json = EXCLUDED.json, updated_at = now()",
                (collection, obj_id, tenant_id, engagement_id, payload),
            )

    def get(self, collection: str, obj_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT json FROM documents WHERE collection = %s AND obj_id = %s",
                (collection, obj_id),
            ).fetchone()
        if row is None:
            return None
        value = row[0]
        return value if isinstance(value, dict) else json.loads(value)

    def delete(self, collection: str, obj_id: str) -> None:
        if collection in _APPEND_ONLY_COLLECTIONS:
            raise ValueError("DECISIONS_APPEND_ONLY")
        with self._lock:
            try:
                self._conn.execute(
                    "DELETE FROM documents WHERE collection = %s AND obj_id = %s",
                    (collection, obj_id),
                )
            except self._errors.RaiseException as exc:
                raise ValueError("DECISIONS_APPEND_ONLY") from exc

    def list(
        self,
        collection: str,
        *,
        tenant_id: str | None = None,
        engagement_id: str | None = None,
        predicate: Callable[[dict], bool] | None = None,
    ) -> list[dict]:
        sql = "SELECT json FROM documents WHERE collection = %s"
        args: list[Any] = [collection]
        if tenant_id is not None:
            sql += " AND tenant_id = %s"
            args.append(tenant_id)
        if engagement_id is not None:
            sql += " AND engagement_id = %s"
            args.append(engagement_id)
        sql += " ORDER BY seq"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        items = []
        for row in rows:
            value = row[0]
            items.append(value if isinstance(value, dict) else json.loads(value))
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
        try:
            occurred = parse_ts(str(data["occurred_at"]))
        except ValueError as exc:
            raise ValueError("EVENT_INVALID") from exc
        event_id = str(data["event_id"])
        payload = _json_dumps(data)
        engagement_id = data.get("engagement_id") or ""
        tenant_id = data.get("tenant_id") or ""
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO events (event_id, tenant_id, engagement_id, type, occurred_at, json) "
                    "VALUES (%s, %s, %s, %s, %s, %s::jsonb)",
                    (event_id, tenant_id, engagement_id, data["type"], occurred, payload),
                )
            except self._errors.UniqueViolation as exc:
                raise ValueError("DUPLICATE_EVENT") from exc

    def events(self, engagement_id: str | None = None, type: str | None = None) -> list[dict]:
        sql = "SELECT json FROM events"
        clauses: list[str] = []
        args: list[Any] = []
        if engagement_id is not None:
            clauses.append("engagement_id = %s")
            args.append(engagement_id)
        if type is not None:
            clauses.append("type = %s")
            args.append(type)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY seq"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        result = []
        for row in rows:
            value = row[0]
            result.append(value if isinstance(value, dict) else json.loads(value))
        return result

    # -- decisions ---------------------------------------------------------

    def record_decision(self, decision: PolicyDecision, *, action: Action, trace_id: str = "") -> None:
        """Append a decision document and its event atomically.

        Raises ``ValueError("DECISIONS_APPEND_ONLY")`` if the action already has a
        decision.  The event insert also creates the outbox row via trigger.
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
        try:
            occurred = parse_ts(str(event_doc["occurred_at"]))
        except ValueError as exc:
            raise ValueError("EVENT_INVALID") from exc
        with self._lock:
            try:
                with self._conn.transaction():
                    try:
                        self._conn.execute(
                            "INSERT INTO documents (collection, obj_id, tenant_id, engagement_id, json, updated_at) "
                            "VALUES ('decisions', %s, %s, %s, %s::jsonb, now())",
                            (action.id, action.tenant_id, action.engagement_id, _json_dumps(decision_doc)),
                        )
                    except (self._errors.UniqueViolation, self._errors.RaiseException) as exc:
                        raise ValueError("DECISIONS_APPEND_ONLY") from exc
                    self._conn.execute(
                        "INSERT INTO events (event_id, tenant_id, engagement_id, type, occurred_at, json) "
                        "VALUES (%s, %s, %s, %s, %s, %s::jsonb)",
                        (
                            event_doc["event_id"],
                            event_doc.get("tenant_id") or "",
                            event_doc.get("engagement_id") or "",
                            event_doc["type"],
                            occurred,
                            _json_dumps(event_doc),
                        ),
                    )
            except ValueError:
                raise
            except Exception as exc:
                raise ValueError("EVENT_INVALID") from exc

    # -- budgets -----------------------------------------------------------

    def load_budget(self, engagement_id: str) -> BudgetState:
        doc = self.get("runs", f"budget:{engagement_id}")
        if doc is None:
            return BudgetState()
        return BudgetState.from_dict(doc)

    def save_budget(self, engagement_id: str, budget: BudgetState) -> None:
        self.put("runs", f"budget:{engagement_id}", budget.to_dict())

    # -- approvals ---------------------------------------------------------

    def consume_approval(self, approval_id: str, consumed_at: str | None) -> dict | None:
        """Atomically consume an unconsumed approval; return the row or None."""
        stamp = consumed_at or utc_now()
        with self._lock:
            row = self._conn.execute(
                "UPDATE documents SET "
                "json = jsonb_set(json, '{consumed_at}', to_jsonb(%s::text)), "
                "updated_at = now() "
                "WHERE collection = 'approvals' AND obj_id = %s "
                "AND json->>'consumed_at' IS NULL "
                "RETURNING json",
                (stamp, approval_id),
            ).fetchone()
        if row is None:
            return None
        value = row[0]
        return value if isinstance(value, dict) else json.loads(value)

    # -- jobs --------------------------------------------------------------

    def _job_dict(self, row: tuple) -> dict:
        (
            job_id,
            kind,
            tenant_id,
            engagement_id,
            payload,
            status,
            worker_id,
            attempts,
            created_at,
            started_at,
            finished_at,
            error,
            lease_expires_at,
        ) = row
        if not isinstance(payload, dict):
            payload = json.loads(payload)
        return {
            "job_id": job_id,
            "kind": kind,
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "payload": payload,
            "status": status,
            "worker_id": worker_id,
            "attempts": int(attempts),
            "created_at": _iso(created_at),
            "started_at": _iso(started_at) if started_at is not None else None,
            "finished_at": _iso(finished_at) if finished_at is not None else None,
            "error": error,
            "lease_expires_at": _iso(lease_expires_at) if lease_expires_at is not None else None,
        }

    _JOB_COLUMNS = (
        "job_id, kind, tenant_id, engagement_id, payload, status, worker_id, attempts, "
        "created_at, started_at, finished_at, error, lease_expires_at"
    )

    def enqueue_job(
        self,
        kind: str,
        payload: dict,
        *,
        tenant_id: str | None = None,
        engagement_id: str | None = None,
        job_id: str | None = None,
    ) -> dict:
        if not isinstance(kind, str) or not kind:
            raise ValueError("JOB_KIND_REQUIRED")
        if not isinstance(payload, dict):
            raise TypeError("payload must be a dict")
        jid = job_id or new_id("job")
        with self._lock:
            row = self._conn.execute(
                "INSERT INTO jobs (job_id, kind, tenant_id, engagement_id, payload) "
                "VALUES (%s, %s, %s, %s, %s::jsonb) "
                "RETURNING " + self._JOB_COLUMNS,
                (jid, kind, tenant_id, engagement_id, _json_dumps(payload)),
            ).fetchone()
        return self._job_dict(row)

    def get_job(self, job_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT " + self._JOB_COLUMNS + " FROM jobs WHERE job_id = %s",
                (job_id,),
            ).fetchone()
        return self._job_dict(row) if row is not None else None

    @staticmethod
    def _lease_seconds(lease_seconds: Any) -> float:
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, (int, float)):
            raise ValueError("LEASE_SECONDS_INVALID")
        if lease_seconds != lease_seconds or lease_seconds <= 0 or lease_seconds > 86400:
            raise ValueError("LEASE_SECONDS_INVALID")
        return float(lease_seconds)

    def claim_job(self, worker_id: str, lease_seconds: float = 60) -> dict | None:
        """Claim the oldest QUEUED job using FOR UPDATE SKIP LOCKED and grant a lease."""
        if not isinstance(worker_id, str) or not worker_id:
            raise ValueError("WORKER_ID_REQUIRED")
        lease = self._lease_seconds(lease_seconds)
        with self._lock:
            row = self._conn.execute(
                "WITH next_job AS ("
                "  SELECT job_id FROM jobs WHERE status = 'QUEUED' "
                "  ORDER BY created_at, job_id "
                "  FOR UPDATE SKIP LOCKED LIMIT 1"
                ") "
                "UPDATE jobs SET status = 'RUNNING', worker_id = %s, "
                "attempts = attempts + 1, started_at = now(), "
                "lease_expires_at = now() + (%s * interval '1 second') "
                "WHERE job_id = (SELECT job_id FROM next_job) "
                "RETURNING " + self._JOB_COLUMNS,
                (worker_id, lease),
            ).fetchone()
        return self._job_dict(row) if row is not None else None

    def renew_job_lease(self, job_id: str, worker_id: str, lease_seconds: float = 60) -> bool:
        """Extend the lease for a job still owned by this worker."""
        if not isinstance(job_id, str) or not job_id:
            raise ValueError("JOB_ID_REQUIRED")
        if not isinstance(worker_id, str) or not worker_id:
            raise ValueError("WORKER_ID_REQUIRED")
        lease = self._lease_seconds(lease_seconds)
        with self._lock:
            row = self._conn.execute(
                "UPDATE jobs SET lease_expires_at = now() + (%s * interval '1 second') "
                "WHERE job_id = %s AND worker_id = %s AND status = 'RUNNING' "
                "RETURNING job_id",
                (lease, job_id, worker_id),
            ).fetchone()
        return row is not None

    def reclaim_expired_jobs(self, max_attempts: int = 3) -> dict:
        """Requeue RUNNING jobs whose lease expired, or fail them at max attempts.

        Returns ``{"requeued": [job_id...], "failed": [job_id...]}``.  Rows are
        locked with SKIP LOCKED so parallel workers do not reclaim the same job.
        """
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
            raise ValueError("MAX_ATTEMPTS_INVALID")
        requeued: list[str] = []
        failed: list[str] = []
        with self._lock:
            with self._conn.transaction():
                rows = self._conn.execute(
                    "SELECT job_id, attempts FROM jobs "
                    "WHERE status = 'RUNNING' AND lease_expires_at IS NOT NULL "
                    "AND lease_expires_at < now() "
                    "FOR UPDATE SKIP LOCKED"
                ).fetchall()
                for job_id, attempts in rows:
                    if int(attempts) < max_attempts:
                        self._conn.execute(
                            "UPDATE jobs SET status = 'QUEUED', worker_id = NULL, "
                            "lease_expires_at = NULL, started_at = NULL, error = NULL "
                            "WHERE job_id = %s",
                            (job_id,),
                        )
                        requeued.append(job_id)
                    else:
                        self._conn.execute(
                            "UPDATE jobs SET status = 'FAILED', finished_at = now(), "
                            "lease_expires_at = NULL, error = 'LEASE_EXPIRED' "
                            "WHERE job_id = %s",
                            (job_id,),
                        )
                        failed.append(job_id)
        return {"requeued": requeued, "failed": failed}

    def finish_job(self, job_id: str, status: str, error: str | None = None) -> None:
        if status not in _JOB_STATUSES:
            raise ValueError("JOB_STATUS_INVALID")
        with self._lock:
            row = self._conn.execute(
                "UPDATE jobs SET status = %s, finished_at = now(), error = %s, "
                "lease_expires_at = NULL WHERE job_id = %s RETURNING job_id",
                (status, error, job_id),
            ).fetchone()
        if row is None:
            raise ValueError("JOB_NOT_FOUND")

    def list_jobs(self, *, status: str | None = None, limit: int = 100) -> list[dict]:
        sql = "SELECT " + self._JOB_COLUMNS + " FROM jobs"
        args: list[Any] = []
        if status is not None:
            sql += " WHERE status = %s"
            args.append(status)
        sql += " ORDER BY created_at, job_id LIMIT %s"
        args.append(int(limit))
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [self._job_dict(row) for row in rows]

    # -- outbox ------------------------------------------------------------

    def outbox_events(self, limit: int = 100, *, unpublished_only: bool = True) -> list[dict]:
        sql = (
            "SELECT seq, event_id, topic, payload, created_at, published_at, attempts "
            "FROM outbox"
        )
        if unpublished_only:
            sql += " WHERE published_at IS NULL"
        sql += " ORDER BY seq LIMIT %s"
        with self._lock:
            rows = self._conn.execute(sql, (int(limit),)).fetchall()
        items = []
        for seq, event_id, topic, payload, created_at, published_at, attempts in rows:
            if not isinstance(payload, dict):
                payload = json.loads(payload)
            items.append(
                {
                    "seq": int(seq),
                    "event_id": event_id,
                    "topic": topic,
                    "payload": payload,
                    "created_at": _iso(created_at),
                    "published_at": _iso(published_at) if published_at is not None else None,
                    "attempts": int(attempts),
                }
            )
        return items

    def mark_outbox_published(self, seq: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE outbox SET published_at = now(), attempts = attempts + 1 WHERE seq = %s",
                (int(seq),),
            )

    def record_outbox_failure(self, seq: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE outbox SET attempts = attempts + 1 WHERE seq = %s",
                (int(seq),),
            )

    # -- lifecycle ---------------------------------------------------------

    def ping(self) -> bool:
        try:
            with self._lock:
                self._conn.execute("SELECT 1").fetchone()
            return True
        except Exception:
            return False

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    def __enter__(self) -> "PostgresStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


__all__ = ["PostgresStore", "StoreUnavailable", "split_sql_statements"]
