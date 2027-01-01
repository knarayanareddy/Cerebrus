"""PostgreSQL persistence backend for AEGIS v1.0.

Matches the ``aegis.store.Store`` document/event API and adds an atomic approval
consume, a job queue with ``FOR UPDATE SKIP LOCKED``, and the transactional outbox
created by the ``events_outbox`` trigger from ``migrations/0001_init.sql``.

``psycopg`` is imported lazily: importing this module works without it, and
constructing :class:`PostgresStore` without ``psycopg`` raises
:class:`StoreUnavailable` with code ``PSYCOPG_REQUIRED`` (fail closed).
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from .models import (
    Action,
    BudgetState,
    PolicyDecision,
    RunEvent,
    new_id,
    parse_ts,
    utc_now,
)

from .store import AUDIT_GAP_COLLECTION, _APPEND_ONLY_COLLECTIONS, _append_only_error

# ``decisions`` and ``audit_gaps`` are append-only document collections.
# ``_APPEND_ONLY_COLLECTIONS`` is shared with the SQLite store.
assert AUDIT_GAP_COLLECTION in _APPEND_ONLY_COLLECTIONS
_JOB_STATUSES = frozenset({"DONE", "FAILED", "CANCELLED"})
_MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"
_MIGRATION_FILE_RE = re.compile(r"^(\d{4})_[A-Za-z0-9_]+\.sql$")
_MIGRATION_VERSION_RE = re.compile(r"INSERT\s+INTO\s+schema_migrations\b", re.IGNORECASE)
# Explicit unversioned SQL files applied by name outside the ordered loop.
_KNOWN_UNVERSIONED_MIGRATIONS = frozenset({"0005_audit_gaps_append_only.sql"})


def _discover_migrations(migrations_dir: Path | None = None) -> tuple[tuple[str, Path], ...]:
    """Return every versioned ``NNNN_name.sql`` migration in filename order.

    Versioned migrations are SQL files that insert their version into
    ``schema_migrations``. Unversioned files such as the idempotent
    ``0005_audit_gaps_append_only.sql`` guard are applied explicitly once in
    ``_ensure_schema`` and are not part of the ordered version loop. Missing
    migrations fail closed instead of silently omitting tables/columns from a
    standalone Python worker.
    """
    directory = migrations_dir or _MIGRATIONS_DIR
    if not directory.is_dir():
        raise StoreUnavailable("MIGRATION_DIR_MISSING", f"{directory} is missing")
    found: list[tuple[str, Path]] = []
    for path in sorted(directory.iterdir(), key=lambda item: item.name):
        if not path.is_file():
            continue
        match = _MIGRATION_FILE_RE.match(path.name)
        if not match:
            continue
        try:
            sql = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise StoreUnavailable("MIGRATION_UNREADABLE", path.name) from exc
        if not _MIGRATION_VERSION_RE.search(sql):
            if path.name in _KNOWN_UNVERSIONED_MIGRATIONS:
                continue
            raise StoreUnavailable("MIGRATION_VERSION_MISSING", path.name)
        found.append((match.group(1), path))
    if not found:
        raise StoreUnavailable("MIGRATION_MISSING", "no migrations found")
    return tuple(found)


_AUDIT_GAP_MIGRATION = Path(__file__).resolve().parent.parent / "migrations" / "0005_audit_gaps_append_only.sql"
_SCHEMA_LOCK_KEY = 741103001
_ENSURED: set[str] = set()
_ENSURED_LOCK = threading.Lock()


class StoreUnavailable(RuntimeError):
    """Raised when the PostgreSQL backend cannot be used."""

    def __init__(self, code: str, message: str | None = None):
        self.code = code
        super().__init__(message or code)


_MIGRATIONS: tuple[tuple[str, Path], ...] = _discover_migrations()

class StaleFenceError(ValueError):
    """Raised when a worker writes with a stale or lost job fence token.

    The write must not be applied: another attempt owns the job now.
    """

    code = "STALE_FENCE_TOKEN"

    def __init__(self, message: str = "STALE_FENCE_TOKEN"):
        super().__init__(message)


def _validate_fence_token(token: Any) -> int:
    if isinstance(token, bool) or not isinstance(token, int) or token < 0:
        raise ValueError("FENCE_TOKEN_INVALID")
    return token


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


def _atomic_change_lock_key(collection: str) -> int:
    """Stable signed int64 advisory-lock key for one document collection."""
    digest = hashlib.sha256(f"aegis:atomic_change:{collection}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


class PostgresStore:
    """PostgreSQL document/event store compatible with ``aegis.store.Store``."""

    CAPABILITIES = frozenset({"atomic_change"})

    def capabilities(self) -> frozenset[str]:
        """Advertise store guarantees callers may rely on."""
        return self.CAPABILITIES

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
        self._fence_local = threading.local()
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
        scripts: list[tuple[str, list[str]]] = []
        migrations = _discover_migrations()
        for version, sql_path in migrations:
            if not sql_path.is_file():
                raise StoreUnavailable("MIGRATION_MISSING", f"{sql_path.name} is missing")
            scripts.append((version, split_sql_statements(sql_path.read_text(encoding="utf-8"))))
        with self._lock:
            with self._conn.transaction():
                self._conn.execute("SELECT pg_advisory_xact_lock(%s)", (_SCHEMA_LOCK_KEY,))
                for version, statements in scripts:
                    applied = False
                    # to_regclass never errors when the table is absent, so the
                    # transaction stays usable on a fresh database.
                    reg = self._conn.execute(
                        "SELECT to_regclass('schema_migrations')"
                    ).fetchone()
                    if reg is not None and reg[0] is not None:
                        row = self._conn.execute(
                            "SELECT 1 FROM schema_migrations WHERE version = %s",
                            (version,),
                        ).fetchone()
                        applied = row is not None
                    if not applied:
                        for stmt in statements:
                            self._conn.execute(stmt)
                        continue
                    if version == "0001":
                        # Schema already recorded; still verify the core table exists.
                        self._conn.execute("SELECT 1 FROM documents LIMIT 1").fetchone()
                        # Idempotent upgrade for databases created before job leases.
                        self._conn.execute(
                            "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS lease_expires_at timestamptz"
                        )
                    elif version == "0002":
                        # Database recorded 0002; verify the fence column and
                        # receipt tables exist (fail closed if the schema drifts).
                        self._conn.execute(
                            "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS fence_token bigint NOT NULL DEFAULT 0"
                        )
                        self._conn.execute("SELECT 1 FROM job_side_effects LIMIT 1").fetchone()
                        self._conn.execute("SELECT 1 FROM outbox_deliveries LIMIT 1").fetchone()
                        self._conn.execute(
                            "ALTER TABLE outbox_deliveries ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0"
                        )
                        self._conn.execute(
                            "ALTER TABLE outbox_deliveries ADD COLUMN IF NOT EXISTS max_attempts integer NOT NULL DEFAULT 3"
                        )
                # Idempotent append-only guard for audit_gaps on all schemas.
                for stmt in split_sql_statements(_AUDIT_GAP_MIGRATION.read_text(encoding="utf-8")):
                    self._conn.execute(stmt)
        with _ENSURED_LOCK:
            _ENSURED.add(self.dsn)

    # -- job fencing -------------------------------------------------------

    def _fence_stack(self) -> list[tuple[str, int]]:
        stack = getattr(self._fence_local, "stack", None)
        if stack is None:
            stack = []
            self._fence_local.stack = stack
        return stack

    def _active_fence(self) -> tuple[str, int] | None:
        stack = self._fence_stack()
        return stack[-1] if stack else None

    def _assert_fence_locked(self, fence: tuple[str, int]) -> None:
        job_id, token = fence
        row = self._conn.execute(
            "SELECT fence_token, status FROM jobs WHERE job_id = %s FOR SHARE",
            (job_id,),
        ).fetchone()
        if row is None or int(row[0]) != token or row[1] != "RUNNING":
            raise StaleFenceError()

    @contextmanager
    def _write_tx(self) -> Iterator[None]:
        """Run a write in a transaction that first verifies the active fence."""
        fence = self._active_fence()
        if fence is None:
            yield
            return
        with self._conn.transaction():
            self._assert_fence_locked(fence)
            yield

    @contextmanager
    def fenced_job(self, job_id: str, fence_token: int) -> Iterator["PostgresStore"]:
        """Bind this thread's writes to a claimed job attempt.

        While the guard is active, every document, event, decision, approval,
        side-effect and outbox receipt write first locks the job row FOR SHARE
        and checks that the fence token still matches and the job is RUNNING.
        A stale attempt gets :class:`StaleFenceError` and writes nothing.
        """
        if not isinstance(job_id, str) or not job_id:
            raise ValueError("JOB_ID_REQUIRED")
        token = _validate_fence_token(fence_token)
        with self._lock:
            row = self._conn.execute(
                "SELECT fence_token, status FROM jobs WHERE job_id = %s",
                (job_id,),
            ).fetchone()
        if row is None:
            raise StaleFenceError()
        if int(row[0]) != token or row[1] != "RUNNING":
            raise StaleFenceError()
        stack = self._fence_stack()
        stack.append((job_id, token))
        try:
            yield self
        finally:
            stack.pop() if stack and stack[-1] == (job_id, token) else stack.remove((job_id, token))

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
        with self._lock, self._write_tx():
            if collection in _APPEND_ONLY_COLLECTIONS:
                try:
                    self._conn.execute(
                        "INSERT INTO documents (collection, obj_id, tenant_id, engagement_id, json, updated_at) "
                        "VALUES (%s, %s, %s, %s, %s::jsonb, now())",
                        (collection, obj_id, tenant_id, engagement_id, payload),
                    )
                except self._errors.UniqueViolation as exc:
                    raise ValueError(_append_only_error(collection)) from exc
                except self._errors.RaiseException as exc:
                    raise ValueError(_append_only_error(collection)) from exc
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
            raise ValueError(_append_only_error(collection))
        with self._lock, self._write_tx():
            try:
                self._conn.execute(
                    "DELETE FROM documents WHERE collection = %s AND obj_id = %s",
                    (collection, obj_id),
                )
            except self._errors.RaiseException as exc:
                raise ValueError(_append_only_error(collection)) from exc

    def atomic_change(
        self,
        collection: str,
        choose: Callable[[list[dict]], tuple[str, dict, str, str] | None],
    ) -> dict | None:
        """Atomically read a collection, choose one document, and persist it.

        A transaction-scoped advisory lock serializes writers for the same
        collection across processes and replicas; ``SELECT ... FOR UPDATE`` plus
        the upsert keeps the read-modify-write in one PostgreSQL transaction.
        When a job fence is active, the job row is checked inside the same
        transaction.  Matches ``aegis.store.Store.atomic_change`` semantics.
        """
        if not isinstance(collection, str) or not collection:
            raise ValueError("COLLECTION_REQUIRED")
        if collection in _APPEND_ONLY_COLLECTIONS:
            raise ValueError(_append_only_error(collection))
        with self._lock:
            fence = self._active_fence()
            with self._conn.transaction():
                if fence is not None:
                    self._assert_fence_locked(fence)
                self._conn.execute(
                    "SELECT pg_advisory_xact_lock(%s)",
                    (_atomic_change_lock_key(collection),),
                )
                rows = self._conn.execute(
                    "SELECT json FROM documents WHERE collection = %s ORDER BY seq FOR UPDATE",
                    (collection,),
                ).fetchall()
                docs = []
                for row in rows:
                    value = row[0]
                    docs.append(value if isinstance(value, dict) else json.loads(value))
                change = choose(docs)
                if change is None:
                    return None
                obj_id, data, tenant_id, engagement_id = change
                if not isinstance(obj_id, str) or not obj_id:
                    raise ValueError("OBJ_ID_REQUIRED")
                if not isinstance(data, dict):
                    raise TypeError("data must be a dict")
                self._conn.execute(
                    "INSERT INTO documents (collection, obj_id, tenant_id, engagement_id, json, updated_at) "
                    "VALUES (%s, %s, %s, %s, %s::jsonb, now()) "
                    "ON CONFLICT (collection, obj_id) DO UPDATE SET "
                    "tenant_id = EXCLUDED.tenant_id, engagement_id = EXCLUDED.engagement_id, "
                    "json = EXCLUDED.json, updated_at = now()",
                    (collection, obj_id, tenant_id, engagement_id, _json_dumps(data)),
                )
                return data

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
        with self._lock, self._write_tx():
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
                    fence = self._active_fence()
                    if fence is not None:
                        self._assert_fence_locked(fence)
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
        with self._lock, self._write_tx():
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
            fence_token,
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
            "fence_token": int(fence_token or 0),
        }

    _JOB_COLUMNS = (
        "job_id, kind, tenant_id, engagement_id, payload, status, worker_id, attempts, "
        "created_at, started_at, finished_at, error, lease_expires_at, fence_token"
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
        """Claim the oldest QUEUED job and grant a lease and a new fence token."""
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
                "fence_token = fence_token + 1, "
                "lease_expires_at = now() + (%s * interval '1 second') "
                "WHERE job_id = (SELECT job_id FROM next_job) "
                "RETURNING " + self._JOB_COLUMNS,
                (worker_id, lease),
            ).fetchone()
        return self._job_dict(row) if row is not None else None

    def renew_job_lease(
        self,
        job_id: str,
        worker_id: str,
        lease_seconds: float = 60,
        fence_token: int | None = None,
    ) -> bool:
        """Extend the lease for a job still owned by this worker and attempt."""
        if not isinstance(job_id, str) or not job_id:
            raise ValueError("JOB_ID_REQUIRED")
        if not isinstance(worker_id, str) or not worker_id:
            raise ValueError("WORKER_ID_REQUIRED")
        lease = self._lease_seconds(lease_seconds)
        sql = (
            "UPDATE jobs SET lease_expires_at = now() + (%s * interval '1 second') "
            "WHERE job_id = %s AND worker_id = %s AND status = 'RUNNING' "
        )
        args: list[Any] = [lease, job_id, worker_id]
        if fence_token is not None:
            sql += "AND fence_token = %s "
            args.append(_validate_fence_token(fence_token))
        sql += "RETURNING job_id"
        with self._lock:
            row = self._conn.execute(sql, args).fetchone()
        return row is not None

    def reclaim_expired_jobs(self, max_attempts: int = 3) -> dict:
        """Requeue RUNNING jobs whose lease expired, or fail them at max attempts.

        Every reclaimed row gets a new fence token so the late worker cannot
        finish or write for the old attempt.  Rows are locked with SKIP LOCKED
        so parallel workers do not reclaim the same job.
        Returns ``{"requeued": [job_id...], "failed": [job_id...]}``.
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
                            "lease_expires_at = NULL, started_at = NULL, error = NULL, "
                            "fence_token = fence_token + 1 "
                            "WHERE job_id = %s",
                            (job_id,),
                        )
                        requeued.append(job_id)
                    else:
                        self._conn.execute(
                            "UPDATE jobs SET status = 'FAILED', finished_at = now(), "
                            "lease_expires_at = NULL, error = 'LEASE_EXPIRED', "
                            "fence_token = fence_token + 1 "
                            "WHERE job_id = %s",
                            (job_id,),
                        )
                        failed.append(job_id)
        return {"requeued": requeued, "failed": failed}

    def finish_job(
        self,
        job_id: str,
        status: str,
        error: str | None = None,
        *,
        fence_token: int | None = None,
    ) -> None:
        """Mark a job finished.  With ``fence_token``, only that attempt may win."""
        if status not in _JOB_STATUSES:
            raise ValueError("JOB_STATUS_INVALID")
        if fence_token is not None:
            token = _validate_fence_token(fence_token)
            with self._lock:
                row = self._conn.execute(
                    "UPDATE jobs SET status = %s, finished_at = now(), error = %s, "
                    "lease_expires_at = NULL "
                    "WHERE job_id = %s AND fence_token = %s AND status = 'RUNNING' "
                    "RETURNING job_id",
                    (status, error, job_id, token),
                ).fetchone()
            if row is not None:
                return
            current = self.get_job(job_id)
            if current is None:
                raise ValueError("JOB_NOT_FOUND")
            raise StaleFenceError()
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

    def claim_outbox_receipt(
        self,
        consumer: str,
        event_id: str,
        *,
        lease_seconds: float = 300.0,
        max_attempts: int = 3,
    ) -> tuple[bool, dict | None]:
        """Atomically claim one delivery for a consumer.

        Returns ``(claimed, receipt)``.  ``claimed`` is True for the first
        delivery of this ``(consumer, event_id)`` pair, for a stale ``STARTED``
        receipt whose claim lease expired (crashed consumer), and for a
        ``FAILED`` receipt while ``attempts < max_attempts``.  A ``DONE``
        receipt, an active ``STARTED`` claim, and an exhausted ``FAILED``
        receipt are returned as duplicates without running the handler.
        """
        if not isinstance(consumer, str) or not consumer:
            raise ValueError("CONSUMER_REQUIRED")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError("EVENT_ID_REQUIRED")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, (int, float)) or lease_seconds <= 0:
            raise ValueError("RECEIPT_LEASE_INVALID")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
            raise ValueError("MAX_ATTEMPTS_INVALID")
        receipt_columns = "status, result, error, attempts, max_attempts"
        with self._lock, self._write_tx():
            row = self._conn.execute(
                "INSERT INTO outbox_deliveries "
                "(consumer, event_id, status, attempts, max_attempts, claimed_at) "
                "VALUES (%s, %s, 'STARTED', 1, %s, now()) "
                "ON CONFLICT (consumer, event_id) DO NOTHING RETURNING " + receipt_columns,
                (consumer, event_id, int(max_attempts)),
            ).fetchone()
            if row is not None:
                return True, {
                    "consumer": consumer, "event_id": event_id, "status": "STARTED",
                    "result": None, "error": None, "attempts": 1,
                    "max_attempts": int(max_attempts),
                }
            existing = self._conn.execute(
                "SELECT " + receipt_columns + ", "
                "(claimed_at < now() - (%s * interval '1 second')) AS stale "
                "FROM outbox_deliveries WHERE consumer = %s AND event_id = %s FOR UPDATE",
                (float(lease_seconds), consumer, event_id),
            ).fetchone()
            if existing is None:
                return False, None
            status, result, error, attempts, row_max, stale = existing
            attempts = int(attempts)
            limit = int(row_max or max_attempts)
            if isinstance(result, str):
                try:
                    result = json.loads(result)
                except ValueError:
                    pass
            receipt = {
                "consumer": consumer, "event_id": event_id, "status": status,
                "result": result, "error": error, "attempts": attempts,
                "max_attempts": limit,
            }
            if status == "DONE":
                return False, receipt
            reclaim = False
            if status == "FAILED" and attempts < limit:
                reclaim = True
            elif status == "STARTED" and stale and attempts < limit:
                reclaim = True
            if not reclaim:
                return False, receipt
            updated = self._conn.execute(
                "UPDATE outbox_deliveries SET status = 'STARTED', attempts = attempts + 1, "
                "claimed_at = now(), error = NULL, processed_at = NULL "
                "WHERE consumer = %s AND event_id = %s RETURNING attempts",
                (consumer, event_id),
            ).fetchone()
            new_attempts = int(updated[0]) if updated is not None else attempts + 1
            return True, {
                "consumer": consumer, "event_id": event_id, "status": "STARTED",
                "result": result, "error": None, "attempts": new_attempts,
                "max_attempts": limit,
            }

    def finish_outbox_receipt(
        self,
        consumer: str,
        event_id: str,
        *,
        status: str = "DONE",
        result: Any = None,
        error: str | None = None,
    ) -> None:
        if not isinstance(consumer, str) or not consumer:
            raise ValueError("CONSUMER_REQUIRED")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError("EVENT_ID_REQUIRED")
        if status not in ("DONE", "FAILED"):
            raise ValueError("RECEIPT_STATUS_INVALID")
        with self._lock, self._write_tx():
            self._conn.execute(
                "UPDATE outbox_deliveries SET status = %s, result = %s::jsonb, error = %s, "
                "processed_at = now() WHERE consumer = %s AND event_id = %s",
                (status, _json_dumps(result) if result is not None else None, error, consumer, event_id),
            )

    def retry_outbox_receipt(self, consumer: str, event_id: str) -> bool:
        """Operator recovery: allow a FAILED or stuck STARTED receipt to retry.

        A ``DONE`` receipt is never reopened (duplicate delivery stays
        idempotent).  The attempt counter is reset so the next claim reclaims
        the receipt within its ``max_attempts`` bound.
        """
        if not isinstance(consumer, str) or not consumer:
            raise ValueError("CONSUMER_REQUIRED")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError("EVENT_ID_REQUIRED")
        with self._lock, self._write_tx():
            row = self._conn.execute(
                "SELECT status FROM outbox_deliveries "
                "WHERE consumer = %s AND event_id = %s FOR UPDATE",
                (consumer, event_id),
            ).fetchone()
            if row is None:
                raise ValueError("RECEIPT_NOT_FOUND")
            if row[0] == "DONE":
                raise ValueError("RECEIPT_ALREADY_DONE")
            self._conn.execute(
                "UPDATE outbox_deliveries SET status = 'FAILED', attempts = 0, error = NULL, "
                "processed_at = NULL, claimed_at = now() "
                "WHERE consumer = %s AND event_id = %s",
                (consumer, event_id),
            )
        return True

    # -- side effects ------------------------------------------------------

    @staticmethod
    def _side_effect_dict(row: tuple) -> dict:
        key, kind, job_id, tenant_id, engagement_id, request_hash, status, result, error, attempts = row
        if isinstance(result, str):
            try:
                result = json.loads(result)
            except ValueError:
                pass
        return {
            "idempotency_key": key,
            "kind": kind,
            "job_id": job_id,
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "request_hash": request_hash,
            "status": status,
            "result": result,
            "error": error,
            "attempts": int(attempts),
        }

    _SIDE_EFFECT_COLUMNS = (
        "idempotency_key, kind, job_id, tenant_id, engagement_id, request_hash, "
        "status, result, error, attempts"
    )

    def begin_side_effect(
        self,
        idempotency_key: str,
        kind: str,
        *,
        job_id: str | None = None,
        tenant_id: str = "",
        engagement_id: str = "",
        request_hash: str = "",
    ) -> dict:
        """Claim a side effect key.  A COMPLETED key is returned unchanged."""
        if not isinstance(idempotency_key, str) or not idempotency_key or len(idempotency_key) > 200:
            raise ValueError("IDEMPOTENCY_KEY_REQUIRED")
        if not isinstance(kind, str) or not kind:
            raise ValueError("SIDE_EFFECT_KIND_REQUIRED")
        select_sql = (
            "SELECT " + self._SIDE_EFFECT_COLUMNS + " FROM job_side_effects "
            "WHERE idempotency_key = %s"
        )
        with self._lock, self._write_tx():
            inserted = self._conn.execute(
                "INSERT INTO job_side_effects "
                "(idempotency_key, kind, job_id, tenant_id, engagement_id, request_hash) "
                "VALUES (%s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (idempotency_key) DO NOTHING "
                "RETURNING " + self._SIDE_EFFECT_COLUMNS,
                (idempotency_key, kind, job_id, tenant_id, engagement_id, request_hash),
            ).fetchone()
            if inserted is not None:
                row = inserted
            else:
                existing = self._conn.execute(select_sql, (idempotency_key,)).fetchone()
                if existing is None:
                    raise StoreUnavailable("SIDE_EFFECT_MISSING", "side-effect row missing")
                record = self._side_effect_dict(existing)
                # Validate reuse before mutating anything.
                if record["kind"] != kind:
                    raise ValueError("IDEMPOTENCY_KEY_REUSED")
                if request_hash and record["request_hash"] and record["request_hash"] != request_hash:
                    raise ValueError("IDEMPOTENCY_KEY_REUSED")
                if record["status"] == "COMPLETED":
                    return record
                self._conn.execute(
                    "UPDATE job_side_effects SET attempts = attempts + 1, "
                    "job_id = COALESCE(%s, job_id), updated_at = now() "
                    "WHERE idempotency_key = %s AND status <> 'COMPLETED'",
                    (job_id, idempotency_key),
                )
                row = self._conn.execute(select_sql, (idempotency_key,)).fetchone()
        if row is None:
            raise StoreUnavailable("SIDE_EFFECT_MISSING", "side-effect row missing after insert")
        record = self._side_effect_dict(row)
        if record["kind"] != kind:
            raise ValueError("IDEMPOTENCY_KEY_REUSED")
        if request_hash and record["request_hash"] and record["request_hash"] != request_hash:
            raise ValueError("IDEMPOTENCY_KEY_REUSED")
        return record

    def complete_side_effect(self, idempotency_key: str, result: Any) -> None:
        with self._lock, self._write_tx():
            row = self._conn.execute(
                "UPDATE job_side_effects SET status = 'COMPLETED', result = %s::jsonb, "
                "error = NULL, updated_at = now() "
                "WHERE idempotency_key = %s AND status <> 'COMPLETED' RETURNING idempotency_key",
                (_json_dumps(result) if result is not None else None, idempotency_key),
            ).fetchone()
        if row is None:
            current = self.get_side_effect(idempotency_key)
            if current is None:
                raise ValueError("SIDE_EFFECT_NOT_FOUND")
            # Already completed: never overwrite the first recorded result.

    def fail_side_effect(self, idempotency_key: str, error: str) -> None:
        with self._lock, self._write_tx():
            self._conn.execute(
                "UPDATE job_side_effects SET status = 'FAILED', error = %s, updated_at = now() "
                "WHERE idempotency_key = %s AND status <> 'COMPLETED'",
                (str(error)[:500], idempotency_key),
            )

    def get_side_effect(self, idempotency_key: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT " + self._SIDE_EFFECT_COLUMNS + " FROM job_side_effects "
                "WHERE idempotency_key = %s",
                (idempotency_key,),
            ).fetchone()
        return self._side_effect_dict(row) if row is not None else None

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


__all__ = ["PostgresStore", "StoreUnavailable", "StaleFenceError", "split_sql_statements"]
