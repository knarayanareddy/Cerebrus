"""Cautious semantic memory for AEGIS.

Memory stores redacted lessons and procedures with a deterministic 64-dimension
embedding.  It is never authoritative: no function here creates approvals,
assets, findings or scope, and searches always filter by tenant.

Two backends are provided:
- ``SQLiteMemoryStore`` stores documents in an existing ``Store`` (no new deps).
- ``PgVectorMemoryStore`` uses an optional ``psycopg`` connection and the
  ``memories(embedding vector(64))`` table from ``migrations/0001_init.sql``.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any, Callable

from aegis.models import new_id, utc_now
from aegis.redaction import redact_structure, redact_text, truncate_text

EMBEDDING_DIM = 64
MAX_CONTENT_BYTES = 32768
_TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")


class MemoryError_(RuntimeError):
    """Memory failure with a stable code."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = str(code)
        self.message = str(message) if message else self.code
        super().__init__(f"{self.code}: {self.message}")


def embed_text(text: str, dimensions: int = EMBEDDING_DIM) -> list[float]:
    """Deterministic hashed bag-of-words embedding (unit length when non-empty)."""
    if dimensions <= 0:
        raise ValueError("dimensions must be positive")
    vector = [0.0] * dimensions
    tokens = _TOKEN_RE.findall(str(text).lower())
    for token in tokens:
        import hashlib

        digest = hashlib.sha256(token.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:4], "big") % dimensions
        sign = 1.0 if digest[4] & 1 else -1.0
        vector[bucket] += sign
    norm = math.sqrt(sum(value * value for value in vector))
    if norm == 0:
        return vector
    return [round(value / norm, 8) for value in vector]


def cosine_similarity(left: list[float], right: list[float]) -> float:
    if not left or not right or len(left) != len(right):
        return 0.0
    dot = sum(a * b for a, b in zip(left, right))
    norm_left = math.sqrt(sum(a * a for a in left))
    norm_right = math.sqrt(sum(b * b for b in right))
    if norm_left == 0 or norm_right == 0:
        return 0.0
    return dot / (norm_left * norm_right)


def _validate_embedding(vector: Any) -> list[float]:
    if not isinstance(vector, (list, tuple)) or len(vector) != EMBEDDING_DIM:
        raise MemoryError_("INVALID_EMBEDDING", f"embedding must have {EMBEDDING_DIM} dimensions")
    out: list[float] = []
    for value in vector:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
            raise MemoryError_("INVALID_EMBEDDING", "embedding values must be finite numbers")
        out.append(float(value))
    return out


def _prepare_content(content: Any) -> tuple[str, str]:
    if not isinstance(content, str) or not content.strip():
        raise MemoryError_("CONTENT_REQUIRED", "memory content must be non-empty text")
    if len(content.encode("utf-8")) > MAX_CONTENT_BYTES:
        raise MemoryError_("CONTENT_TOO_LARGE", "memory content exceeds 32 KB")
    redacted, _ = redact_text(content)
    return content, redacted


def _prepare_metadata(metadata: Any) -> dict:
    if metadata is None:
        return {}
    if not isinstance(metadata, dict):
        raise MemoryError_("INVALID_METADATA", "metadata must be an object")
    redacted = redact_structure(metadata)
    return redacted if isinstance(redacted, dict) else {}


def _vector_literal(vector: list[float]) -> str:
    return "[" + ",".join(repr(float(value)) for value in vector) + "]"


def _event(event_type: str, *, tenant_id: str, engagement_id: str, payload: dict,
           actor: str = "system") -> dict:
    return {
        "event_id": new_id("evt"),
        "engagement_id": engagement_id,
        "type": event_type,
        "occurred_at": utc_now(),
        "tenant_id": tenant_id,
        "actor": {"kind": "system", "id": actor},
        "payload": payload,
    }


class SQLiteMemoryStore:
    """Dictionary-backed semantic memory stored in ``Store`` collection ``memories``."""

    def __init__(self, store: Any, *, embedder: Callable[[str], list[float]] | None = None) -> None:
        self.store = store
        self._embedder = embedder or embed_text

    def _embed(self, text: str) -> list[float]:
        return _validate_embedding(self._embedder(text))

    def add(self, *, tenant_id: str, engagement_id: str = "", kind: str, content: str,
            metadata: dict | None = None, source_run_id: str | None = None,
            actor: str = "system") -> dict:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise MemoryError_("TENANT_REQUIRED", "tenant_id is required")
        if not isinstance(kind, str) or not kind.strip() or len(kind) > 64:
            raise MemoryError_("KIND_REQUIRED", "kind must be a short non-empty string")
        if not isinstance(engagement_id, str):
            raise MemoryError_("INVALID_ENGAGEMENT", "engagement_id must be a string")
        _, redacted = _prepare_content(content)
        safe_metadata = _prepare_metadata(metadata)
        embedding = self._embed(redacted)
        memory = {
            "memory_id": new_id("mem"),
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "kind": kind.strip(),
            "content": redacted,
            "metadata": safe_metadata,
            "embedding": embedding,
            "source_run_id": source_run_id,
            "validity": "active",
            "created_at": utc_now(),
        }
        self.store.put("memories", memory["memory_id"], memory,
                       tenant_id=tenant_id, engagement_id=engagement_id)
        try:
            self.store.append_event(_event(
                "memory.created", tenant_id=tenant_id, engagement_id=engagement_id,
                actor=actor, payload={"memory_id": memory["memory_id"], "kind": memory["kind"],
                                      "source_run_id": source_run_id},
            ))
        except Exception:
            pass
        return memory

    def search(self, *, tenant_id: str, query: str, engagement_id: str | None = None,
               top_k: int = 5, kinds: list[str] | tuple[str, ...] | None = None,
               actor: str = "system") -> list[dict]:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise MemoryError_("TENANT_REQUIRED", "tenant_id is required")
        if not isinstance(query, str) or not query.strip():
            raise MemoryError_("QUERY_REQUIRED", "query must be non-empty text")
        if isinstance(top_k, bool) or not isinstance(top_k, int) or not (1 <= top_k <= 50):
            raise MemoryError_("INVALID_TOP_K", "top_k must be between 1 and 50")
        query_embedding = self._embed(query)
        kind_filter = {str(k) for k in kinds} if kinds else None
        docs = self.store.list("memories", tenant_id=tenant_id, engagement_id=engagement_id)
        scored: list[tuple[float, dict]] = []
        for doc in docs:
            if not isinstance(doc, dict) or doc.get("validity", "active") != "active":
                continue
            if doc.get("tenant_id") != tenant_id:
                continue
            if kind_filter is not None and doc.get("kind") not in kind_filter:
                continue
            embedding = doc.get("embedding")
            if not isinstance(embedding, list) or len(embedding) != EMBEDDING_DIM:
                continue
            score = cosine_similarity(query_embedding, [float(v) for v in embedding])
            scored.append((score, doc))
        scored.sort(key=lambda item: (-item[0], str(item[1].get("memory_id", ""))))
        results = []
        for score, doc in scored[:top_k]:
            results.append({
                "memory_id": doc.get("memory_id"),
                "content": doc.get("content", ""),
                "score": round(score, 8),
                "kind": doc.get("kind", ""),
                "source_run_id": doc.get("source_run_id"),
                "metadata": doc.get("metadata") or {},
                "engagement_id": doc.get("engagement_id", ""),
                "created_at": doc.get("created_at", ""),
            })
        try:
            self.store.append_event(_event(
                "memory.retrieved", tenant_id=tenant_id, engagement_id=engagement_id or "",
                actor=actor, payload={"returned": [r["memory_id"] for r in results],
                                      "top_k": top_k},
            ))
        except Exception:
            pass
        return results

    def list(self, tenant_id: str, engagement_id: str | None = None) -> list[dict]:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise MemoryError_("TENANT_REQUIRED", "tenant_id is required")
        docs = self.store.list("memories", tenant_id=tenant_id, engagement_id=engagement_id)
        return [doc for doc in docs
                if isinstance(doc, dict) and doc.get("tenant_id") == tenant_id
                and doc.get("validity", "active") == "active"]

    def delete(self, memory_id: str, *, tenant_id: str) -> bool:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise MemoryError_("TENANT_REQUIRED", "tenant_id is required")
        doc = self.store.get("memories", str(memory_id))
        if not doc or doc.get("tenant_id") != tenant_id:
            return False
        self.store.delete("memories", str(memory_id))
        return True


class PgVectorMemoryStore:
    """pgvector-backed semantic memory using optional ``psycopg``."""

    def __init__(self, dsn: str, *, embedder: Callable[[str], list[float]] | None = None,
                 connect_kwargs: dict | None = None, event_store: Any = None) -> None:
        try:
            import psycopg  # type: ignore
        except Exception:
            raise MemoryError_("PSYCOPG_REQUIRED", "psycopg is required for PgVectorMemoryStore") from None
        if not isinstance(dsn, str) or not dsn.strip():
            raise MemoryError_("DSN_REQUIRED", "PostgreSQL DSN is required")
        self._psycopg = psycopg
        self._embedder = embedder or embed_text
        self._event_store = event_store
        self._conn = psycopg.connect(dsn, autocommit=True, **(connect_kwargs or {}))

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    def __enter__(self) -> "PgVectorMemoryStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _embed(self, text: str) -> list[float]:
        return _validate_embedding(self._embedder(text))

    def _record(self, event_type: str, *, tenant_id: str, engagement_id: str, payload: dict,
                actor: str = "system") -> None:
        if self._event_store is None:
            return
        try:
            self._event_store.append_event(_event(
                event_type, tenant_id=tenant_id, engagement_id=engagement_id,
                actor=actor, payload=payload,
            ))
        except Exception:
            pass

    def add(self, *, tenant_id: str, engagement_id: str = "", kind: str, content: str,
            metadata: dict | None = None, source_run_id: str | None = None,
            actor: str = "system") -> dict:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise MemoryError_("TENANT_REQUIRED", "tenant_id is required")
        if not isinstance(kind, str) or not kind.strip() or len(kind) > 64:
            raise MemoryError_("KIND_REQUIRED", "kind must be a short non-empty string")
        _, redacted = _prepare_content(content)
        safe_metadata = _prepare_metadata(metadata)
        embedding = self._embed(redacted)
        memory_id = new_id("mem")
        created_at = utc_now()
        with self._conn.cursor() as cur:
            cur.execute(
                "INSERT INTO memories (memory_id, tenant_id, engagement_id, kind, content, "
                "metadata, embedding, source_run_id, created_at) "
                "VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::vector, %s, %s)",
                (memory_id, tenant_id, engagement_id, kind.strip(), redacted,
                 json.dumps(safe_metadata, ensure_ascii=False), _vector_literal(embedding),
                 source_run_id, created_at),
            )
            self._conn.commit()
        self._record("memory.created", tenant_id=tenant_id, engagement_id=engagement_id,
                     actor=actor, payload={"memory_id": memory_id, "kind": kind.strip(),
                                           "source_run_id": source_run_id})
        return {
            "memory_id": memory_id, "tenant_id": tenant_id, "engagement_id": engagement_id,
            "kind": kind.strip(), "content": redacted, "metadata": safe_metadata,
            "embedding": embedding, "source_run_id": source_run_id,
            "validity": "active", "created_at": created_at,
        }

    def search(self, *, tenant_id: str, query: str, engagement_id: str | None = None,
               top_k: int = 5, kinds: list[str] | tuple[str, ...] | None = None,
               actor: str = "system") -> list[dict]:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise MemoryError_("TENANT_REQUIRED", "tenant_id is required")
        if not isinstance(query, str) or not query.strip():
            raise MemoryError_("QUERY_REQUIRED", "query must be non-empty text")
        if isinstance(top_k, bool) or not isinstance(top_k, int) or not (1 <= top_k <= 50):
            raise MemoryError_("INVALID_TOP_K", "top_k must be between 1 and 50")
        query_vector = _vector_literal(self._embed(query))
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]
        if engagement_id is not None:
            clauses.append("engagement_id = %s")
            params.append(engagement_id)
        if kinds:
            clauses.append("kind = ANY(%s)")
            params.append([str(k) for k in kinds])
        sql = (
            "SELECT memory_id, tenant_id, engagement_id, kind, content, metadata, source_run_id, "
            "created_at, (1 - (embedding <=> %s::vector)) AS score FROM memories WHERE "
            + " AND ".join(clauses)
            + " ORDER BY embedding <=> %s::vector, memory_id LIMIT %s"
        )
        query_params = [query_vector] + params + [query_vector, top_k]
        with self._conn.cursor() as cur:
            cur.execute(sql, query_params)
            rows = cur.fetchall()
        results = []
        for row in rows:
            memory_id, row_tenant, row_engagement, kind, content, metadata, source_run_id, created_at, score = row
            if row_tenant != tenant_id:
                continue
            if isinstance(created_at, str):
                created_text = created_at
            elif hasattr(created_at, "isoformat"):
                created_text = created_at.isoformat()
            else:
                created_text = str(created_at)
            results.append({
                "memory_id": memory_id,
                "content": content,
                "score": round(float(score or 0.0), 8),
                "kind": kind,
                "source_run_id": source_run_id,
                "metadata": metadata if isinstance(metadata, dict) else {},
                "engagement_id": row_engagement or "",
                "created_at": created_text,
            })
        self._record("memory.retrieved", tenant_id=tenant_id, engagement_id=engagement_id or "",
                     actor=actor, payload={"returned": [r["memory_id"] for r in results],
                                           "top_k": top_k})
        return results

    def list(self, tenant_id: str, engagement_id: str | None = None) -> list[dict]:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise MemoryError_("TENANT_REQUIRED", "tenant_id is required")
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]
        if engagement_id is not None:
            clauses.append("engagement_id = %s")
            params.append(engagement_id)
        sql = ("SELECT memory_id, tenant_id, engagement_id, kind, content, metadata, source_run_id, "
               "created_at FROM memories WHERE " + " AND ".join(clauses) +
               " ORDER BY created_at, memory_id")
        with self._conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
        out = []
        for row in rows:
            memory_id, row_tenant, row_engagement, kind, content, metadata, source_run_id, created_at = row
            created_text = created_at.isoformat() if hasattr(created_at, "isoformat") else str(created_at)
            out.append({
                "memory_id": memory_id, "tenant_id": row_tenant,
                "engagement_id": row_engagement or "", "kind": kind, "content": content,
                "metadata": metadata if isinstance(metadata, dict) else {},
                "source_run_id": source_run_id, "validity": "active", "created_at": created_text,
            })
        return out

    def delete(self, memory_id: str, *, tenant_id: str) -> bool:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise MemoryError_("TENANT_REQUIRED", "tenant_id is required")
        with self._conn.cursor() as cur:
            cur.execute("DELETE FROM memories WHERE memory_id = %s AND tenant_id = %s RETURNING memory_id",
                        (str(memory_id), tenant_id))
            row = cur.fetchone()
            self._conn.commit()
        return row is not None


# The default memory store name used by callers and tests.
MemoryStore = SQLiteMemoryStore


def summarize_chain(events: list[dict], *, max_events: int = 20,
                    max_chars: int = 4000) -> dict:
    """Bounded, redacted summary of events that links back to source event ids."""
    if not isinstance(events, list):
        raise MemoryError_("INVALID_EVENTS", "events must be a list")
    if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events <= 0:
        raise MemoryError_("INVALID_MAX_EVENTS", "max_events must be a positive integer")
    selected = [e for e in events if isinstance(e, dict)][-max_events:]
    event_ids: list[str] = []
    lines: list[str] = []
    for event in selected:
        event_id = str(event.get("event_id", ""))
        event_type = str(event.get("type", "unknown"))
        occurred = str(event.get("occurred_at", ""))
        event_ids.append(event_id)
        raw_line = f"{occurred} {event_type} [{event_id}]"
        safe_line, _ = redact_text(raw_line)
        lines.append(safe_line[:300])
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = truncate_text(text, max_chars)
    text, _ = redact_text(text)
    return {
        "event_ids": event_ids,
        "event_count": len(selected),
        "source_event_count": len(events),
        "truncated": len(events) > len(selected),
        "text": text,
        "token_estimate": max(1, len(text) // 4),
        "authoritative": False,
    }


__all__ = [
    "EMBEDDING_DIM",
    "MAX_CONTENT_BYTES",
    "MemoryError_",
    "MemoryStore",
    "PgVectorMemoryStore",
    "SQLiteMemoryStore",
    "cosine_similarity",
    "embed_text",
    "summarize_chain",
]
