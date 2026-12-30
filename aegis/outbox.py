"""Transactional-outbox relay and in-process event bus.

``OutboxRelay`` works with :class:`aegis.pgstore.PostgresStore` (table ``outbox``,
acks persisted with ``mark_outbox_published``) and with the SQLite
:class:`aegis.store.Store` (falls back to its ``events`` table and persists a
cursor document in collection ``outbox``).  Delivery is at-least-once: the relay
acks only after ``EventBus.publish`` succeeds, and consumers deduplicate by
``event_id``.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import queue
import re
import threading
import time
from typing import Any, Callable

_CONSUMER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_EVENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class PublishError(RuntimeError):
    """Raised when an event could not be delivered to every subscriber."""

    def __init__(self, message: str = "PUBLISH_FAILED"):
        super().__init__(message)
        self.code = message


class OutboxRelay:
    """Reads unpublished events from a store and acknowledges them after publish."""

    def __init__(self, store: Any):
        self.store = store
        self._is_postgres = callable(getattr(store, "outbox_events", None)) and callable(
            getattr(store, "mark_outbox_published", None)
        )

    @property
    def backend(self) -> str:
        return "postgres" if self._is_postgres else "events"

    def pending(self, limit: int = 100) -> list[dict]:
        if self._is_postgres:
            rows = self.store.outbox_events(limit=limit, unpublished_only=True)
            return [
                {
                    "seq": int(row["seq"]),
                    "event_id": row["event_id"],
                    "event": row["payload"],
                    "attempts": int(row.get("attempts", 0)),
                }
                for row in rows
            ]
        # SQLite fallback: cursor document tracks the last acknowledged event.
        cursor_doc = self.store.get("outbox", "cursor") or {}
        last_event_id = cursor_doc.get("last_event_id")
        events = self.store.events()
        start = 0
        if last_event_id:
            for index, event in enumerate(events):
                if event.get("event_id") == last_event_id:
                    start = index + 1
                    break
        items = []
        for offset, event in enumerate(events[start : start + limit]):
            items.append(
                {
                    "seq": start + offset + 1,
                    "event_id": event.get("event_id"),
                    "event": event,
                    "attempts": int(cursor_doc.get("attempts", 0)),
                }
            )
        return items

    def ack(self, item: dict | int | str) -> None:
        if self._is_postgres:
            seq = item.get("seq") if isinstance(item, dict) else item
            if seq is None:
                raise ValueError("OUTBOX_ACK_REQUIRED")
            self.store.mark_outbox_published(int(seq))
            return
        events = self.store.events()
        if isinstance(item, dict):
            event_id = item.get("event_id")
            seq = item.get("seq")
        elif isinstance(item, str):
            event_id = item
            seq = None
        else:
            seq = item
            event_id = None
        if event_id is None and seq is not None:
            index = int(seq) - 1
            if 0 <= index < len(events):
                event_id = events[index].get("event_id")
        if not event_id:
            raise ValueError("OUTBOX_ACK_REQUIRED")
        cursor_doc = self.store.get("outbox", "cursor") or {}
        current = cursor_doc.get("last_event_id")
        if current:
            current_index = next(
                (i for i, event in enumerate(events) if event.get("event_id") == current), -1
            )
            target_index = next(
                (i for i, event in enumerate(events) if event.get("event_id") == event_id), -1
            )
            if target_index < current_index:
                return  # never move the cursor backwards
        self.store.put(
            "outbox",
            "cursor",
            {"last_event_id": event_id, "updated_at": item.get("created_at") if isinstance(item, dict) else None},
        )

    def fail(self, item: dict | int | str) -> None:
        """Record a delivery failure without acknowledging (retry stays pending)."""
        if self._is_postgres:
            seq = item.get("seq") if isinstance(item, dict) else item
            if seq is not None and callable(getattr(self.store, "record_outbox_failure", None)):
                self.store.record_outbox_failure(int(seq))


class EventBus:
    """In-process fan-out to subscriber queues.  Caller pumps; no threads.

    Durable consumers registered with :meth:`subscribe_durable` receive every
    relayed event through :class:`DurableOutboxConsumer`, so a handler runs once
    per ``(consumer, event_id)`` even across duplicate deliveries and restarts.
    """

    def __init__(self):
        self._subscribers: list[queue.Queue] = []
        self._durable: list["DurableOutboxConsumer"] = []

    def subscribe(self, maxsize: int = 0) -> queue.Queue:
        sub: queue.Queue = queue.Queue(maxsize=maxsize)
        self._subscribers.append(sub)
        return sub

    def unsubscribe(self, sub: queue.Queue) -> None:
        try:
            self._subscribers.remove(sub)
        except ValueError:
            pass

    def subscribe_durable(
        self,
        store: Any,
        consumer: str,
        handler: Callable[[dict], Any],
        *,
        max_attempts: int = 3,
        lease_seconds: float = 300.0,
    ) -> "DurableOutboxConsumer":
        """Register a durable outbox consumer on the relay pump path."""
        if any(existing.consumer == consumer for existing in self._durable):
            raise ValueError("CONSUMER_ALREADY_SUBSCRIBED")
        durable = DurableOutboxConsumer(
            store, consumer, handler, max_attempts=max_attempts, lease_seconds=lease_seconds,
        )
        self._durable.append(durable)
        return durable

    def unsubscribe_durable(self, consumer: str) -> None:
        self._durable = [item for item in self._durable if item.consumer != consumer]

    @property
    def durable_consumer_count(self) -> int:
        return len(self._durable)

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    def publish(self, event: dict) -> int:
        """Deliver ``event`` to every subscriber, or raise ``PublishError``."""
        delivered = 0
        for sub in list(self._subscribers):
            try:
                sub.put_nowait(event)
                delivered += 1
            except queue.Full as exc:
                raise PublishError("SUBSCRIBER_QUEUE_FULL") from exc
        return delivered

    def pump(self, relay: OutboxRelay, limit: int = 100) -> dict:
        """Publish pending relay items and ack each after successful publish.

        On a publish failure the item is not acked, so the next pump retries it.
        Subscribers may see duplicates (at-least-once); they deduplicate by
        ``event_id``.
        """
        published = 0
        failed = 0
        stopped = False
        for item in relay.pending(limit=limit):
            event = item.get("event") or {}
            try:
                self.publish(event)
            except PublishError:
                failed += 1
                relay.fail(item)
                stopped = True
                break
            delivery_failed = False
            # Every durable consumer sees the event before the item is failed,
            # so one consumer's handler error does not starve the others.  The
            # relay item stays pending until every durable consumer is DONE;
            # a poisoned receipt still holds the relay head (residual risk,
            # recover with retry() or a dead-letter operator step).
            for durable in list(self._durable):
                try:
                    outcome = durable.process(item)
                except Exception:
                    delivery_failed = True
                    continue
                if outcome.get("duplicate") and outcome.get("status") != "DONE":
                    delivery_failed = True
            if delivery_failed:
                failed += 1
                relay.fail(item)
                stopped = True
                break
            relay.ack(item)
            published += 1
        return {"published": published, "failed": failed, "stopped": stopped}


class DeduplicatingConsumer:
    """Consumer helper that ignores already-seen ``event_id`` values."""

    def __init__(self) -> None:
        self.seen: set[str] = set()
        self.events: list[dict] = []

    def accept(self, event: dict) -> bool:
        event_id = str(event.get("event_id") or "")
        if not event_id or event_id in self.seen:
            return False
        self.seen.add(event_id)
        self.events.append(event)
        return True

    def drain(self, sub: queue.Queue) -> int:
        accepted = 0
        while True:
            try:
                event = sub.get_nowait()
            except queue.Empty:
                break
            if self.accept(event):
                accepted += 1
        return accepted


def _json_safe(value: Any) -> Any:
    """Round-trip a value through JSON so it can be stored durably."""
    if value is None:
        return None
    return json.loads(json.dumps(value, ensure_ascii=False, default=str))


class SideEffectLedger:
    """Durable idempotency ledger for external side effects (for example draft PRs).

    A deterministic idempotency key maps one logical operation to one durable
    record.  ``begin`` returns the stored record; when it is ``COMPLETED`` the
    caller must return the stored result instead of repeating the side effect.
    Reusing a key for a different kind or request hash fails closed.

    Uses PostgreSQL ``job_side_effects`` through ``PostgresStore`` when the
    store provides it (atomic, multi-process safe).  Otherwise it stores
    records in the ``side_effects`` document collection (SQLite store or test
    store); that fallback is single-process and protected by a local lock.
    """

    COLLECTION = "side_effects"

    def __init__(self, store: Any) -> None:
        self.store = store
        self._pg = all(
            callable(getattr(store, name, None))
            for name in ("begin_side_effect", "complete_side_effect", "fail_side_effect", "get_side_effect")
        )
        self._lock = threading.Lock()

    @property
    def backend(self) -> str:
        return "postgres" if self._pg else "documents"

    @staticmethod
    def key(*parts: Any) -> str:
        """Build a deterministic idempotency key from operation identity parts."""
        normalized: list[str] = []
        for part in parts:
            if part is None:
                normalized.append("")
            elif isinstance(part, (str, int, float)) and not isinstance(part, bool):
                normalized.append(str(part))
            else:
                raise ValueError("IDEMPOTENCY_KEY_PART_INVALID")
        digest = hashlib.sha256(json.dumps(normalized, ensure_ascii=False).encode("utf-8")).hexdigest()
        return "se_" + digest[:48]

    @staticmethod
    def _validate(key: Any, kind: Any) -> tuple[str, str]:
        if not isinstance(key, str) or not key or len(key) > 200:
            raise ValueError("IDEMPOTENCY_KEY_REQUIRED")
        if not isinstance(kind, str) or not kind or len(kind) > 100:
            raise ValueError("SIDE_EFFECT_KIND_REQUIRED")
        return key, kind

    def get(self, key: str) -> dict | None:
        if self._pg:
            return self.store.get_side_effect(key)
        doc = self.store.get(self.COLLECTION, key)
        return doc if isinstance(doc, dict) else None

    def begin(
        self,
        key: str,
        kind: str,
        *,
        job_id: str | None = None,
        tenant_id: str = "",
        engagement_id: str = "",
        request_hash: str = "",
    ) -> dict:
        key, kind = self._validate(key, kind)
        if self._pg:
            record = self.store.begin_side_effect(
                key, kind, job_id=job_id, tenant_id=str(tenant_id or ""),
                engagement_id=str(engagement_id or ""), request_hash=str(request_hash or ""),
            )
            record = dict(record)
            record["replayed"] = record.get("status") == "COMPLETED"
            return record
        with self._lock:
            doc = self.store.get(self.COLLECTION, key)
            if isinstance(doc, dict):
                if doc.get("kind") != kind:
                    raise ValueError("IDEMPOTENCY_KEY_REUSED")
                if request_hash and doc.get("request_hash") and doc.get("request_hash") != request_hash:
                    raise ValueError("IDEMPOTENCY_KEY_REUSED")
                if doc.get("status") == "COMPLETED":
                    record = dict(doc)
                    record["replayed"] = True
                    return record
                doc = dict(doc)
                doc["attempts"] = int(doc.get("attempts") or 0) + 1
                doc["job_id"] = job_id
                doc["updated_at"] = None
                self.store.put(self.COLLECTION, key, doc)
                record = dict(doc)
                record["replayed"] = False
                return record
            doc = {
                "idempotency_key": key,
                "kind": kind,
                "job_id": job_id,
                "tenant_id": str(tenant_id or ""),
                "engagement_id": str(engagement_id or ""),
                "request_hash": str(request_hash or ""),
                "status": "STARTED",
                "result": None,
                "error": None,
                "attempts": 1,
            }
            self.store.put(self.COLLECTION, key, doc)
            record = dict(doc)
            record["replayed"] = False
            return record

    def complete(self, key: str, result: Any) -> None:
        if self._pg:
            self.store.complete_side_effect(key, _json_safe(result))
            return
        with self._lock:
            doc = self.store.get(self.COLLECTION, key)
            if not isinstance(doc, dict):
                raise ValueError("SIDE_EFFECT_NOT_FOUND")
            if doc.get("status") == "COMPLETED":
                return  # never overwrite the first recorded result
            updated = dict(doc)
            updated["status"] = "COMPLETED"
            updated["result"] = _json_safe(result)
            updated["error"] = None
            self.store.put(self.COLLECTION, key, updated)

    def fail(self, key: str, error: str) -> None:
        if self._pg:
            self.store.fail_side_effect(key, str(error)[:500])
            return
        with self._lock:
            doc = self.store.get(self.COLLECTION, key)
            if not isinstance(doc, dict) or doc.get("status") == "COMPLETED":
                return
            updated = dict(doc)
            updated["status"] = "FAILED"
            updated["error"] = str(error)[:500]
            self.store.put(self.COLLECTION, key, updated)


def _accepts_keyword(fn: Any, name: str) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


class DurableOutboxConsumer:
    """Outbox consumer with a durable per-consumer receipt keyed by ``event_id``.

    The first delivery of an event claims the receipt and runs ``handler``.
    Duplicate deliveries for the same ``(consumer, event_id)`` return the stored
    receipt (``duplicate: True``); a DONE receipt never runs the handler again.

    Recovery is automatic within a bound and explicit when exhausted:
    - a handler error records a FAILED receipt and re-raises; the next delivery
      retries it while ``attempts < max_attempts``;
    - a STARTED receipt left by a crashed consumer is reclaimed after
      ``lease_seconds`` (also within ``max_attempts``);
    - once attempts are exhausted, an operator calls :meth:`retry` to reset the
      receipt without raw SQL.
    """

    COLLECTION = "outbox_receipts"

    def __init__(
        self,
        store: Any,
        consumer: str,
        handler: Callable[[dict], Any],
        *,
        max_attempts: int = 3,
        lease_seconds: float = 300.0,
    ) -> None:
        if not isinstance(consumer, str) or not _CONSUMER_RE.match(consumer):
            raise ValueError("CONSUMER_NAME_INVALID")
        if not callable(handler):
            raise TypeError("handler must be callable")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
            raise ValueError("MAX_ATTEMPTS_INVALID")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, (int, float)) or lease_seconds <= 0:
            raise ValueError("RECEIPT_LEASE_INVALID")
        self.store = store
        self.consumer = consumer
        self.handler = handler
        self.max_attempts = max_attempts
        self.lease_seconds = float(lease_seconds)
        self._pg = all(
            callable(getattr(store, name, None))
            for name in ("claim_outbox_receipt", "finish_outbox_receipt")
        )
        if self._pg:
            self._pg_lease_kw = _accepts_keyword(store.claim_outbox_receipt, "lease_seconds")
            self._pg_max_kw = _accepts_keyword(store.claim_outbox_receipt, "max_attempts")
            self._pg_retry = callable(getattr(store, "retry_outbox_receipt", None))
        else:
            self._pg_lease_kw = False
            self._pg_max_kw = False
            self._pg_retry = False
        self._lock = threading.Lock()

    @property
    def backend(self) -> str:
        return "postgres" if self._pg else "documents"

    @staticmethod
    def _event(item: dict) -> tuple[dict, str]:
        if not isinstance(item, dict):
            raise ValueError("OUTBOX_EVENT_INVALID")
        event = item.get("event") if isinstance(item.get("event"), dict) else item
        event_id = str(event.get("event_id") or "")
        if not _EVENT_ID_RE.match(event_id):
            raise ValueError("OUTBOX_EVENT_ID_INVALID")
        return event, event_id

    def _pg_claim(self, event_id: str) -> tuple[bool, dict | None]:
        kwargs: dict[str, Any] = {}
        if self._pg_lease_kw:
            kwargs["lease_seconds"] = self.lease_seconds
        if self._pg_max_kw:
            kwargs["max_attempts"] = self.max_attempts
        return self.store.claim_outbox_receipt(self.consumer, event_id, **kwargs)

    def _doc_stale(self, receipt: dict) -> bool:
        claimed_at = receipt.get("claimed_at")
        if not isinstance(claimed_at, (int, float)):
            return False
        return (time.time() - float(claimed_at)) >= self.lease_seconds

    def retry(self, event_id: str) -> bool:
        """Operator recovery: allow a FAILED or stuck STARTED receipt to retry."""
        if not isinstance(event_id, str) or not _EVENT_ID_RE.match(event_id):
            raise ValueError("OUTBOX_EVENT_ID_INVALID")
        if self._pg:
            if not self._pg_retry:
                raise ValueError("RECEIPT_RETRY_UNSUPPORTED")
            return bool(self.store.retry_outbox_receipt(self.consumer, event_id))
        obj_id = f"{self.consumer}:{event_id}"
        with self._lock:
            existing = self.store.get(self.COLLECTION, obj_id)
            if not isinstance(existing, dict):
                raise ValueError("RECEIPT_NOT_FOUND")
            if existing.get("status") == "DONE":
                raise ValueError("RECEIPT_ALREADY_DONE")
            reset = dict(existing)
            reset.update({
                "status": "FAILED", "attempts": 0, "error": None,
                "max_attempts": self.max_attempts, "claimed_at": 0.0, "processed_at": None,
            })
            self.store.put(self.COLLECTION, obj_id, reset)
        return True

    def process(self, item: dict) -> dict:
        event, event_id = self._event(item)
        if self._pg:
            claimed, receipt = self._pg_claim(event_id)
            if not claimed:
                receipt = receipt or {}
                return {
                    "event_id": event_id,
                    "duplicate": True,
                    "status": receipt.get("status"),
                    "result": receipt.get("result"),
                    "attempts": receipt.get("attempts"),
                }
            try:
                result = self.handler(event)
            except Exception as exc:
                self.store.finish_outbox_receipt(
                    self.consumer, event_id, status="FAILED", error=type(exc).__name__,
                )
                raise
            safe = _json_safe(result)
            self.store.finish_outbox_receipt(self.consumer, event_id, status="DONE", result=safe)
            return {"event_id": event_id, "duplicate": False, "status": "DONE", "result": safe}
        obj_id = f"{self.consumer}:{event_id}"
        with self._lock:
            existing = self.store.get(self.COLLECTION, obj_id)
            now = time.time()
            if isinstance(existing, dict):
                status = existing.get("status")
                attempts = int(existing.get("attempts") or 0)
                limit = int(existing.get("max_attempts") or self.max_attempts)
                reclaim = False
                if status == "FAILED" and attempts < limit:
                    reclaim = True
                elif status == "STARTED" and attempts < limit and self._doc_stale(existing):
                    reclaim = True
                if not reclaim:
                    return {
                        "event_id": event_id,
                        "duplicate": True,
                        "status": status,
                        "result": existing.get("result"),
                        "attempts": attempts,
                    }
                receipt = dict(existing)
                receipt["attempts"] = attempts + 1
                receipt["max_attempts"] = limit
                receipt["status"] = "STARTED"
                receipt["error"] = None
                receipt["processed_at"] = None
                receipt["claimed_at"] = now
                self.store.put(self.COLLECTION, obj_id, receipt)
            else:
                receipt = {
                    "consumer": self.consumer,
                    "event_id": event_id,
                    "status": "STARTED",
                    "result": None,
                    "error": None,
                    "attempts": 1,
                    "max_attempts": self.max_attempts,
                    "claimed_at": now,
                    "processed_at": None,
                }
                self.store.put(self.COLLECTION, obj_id, receipt)
            try:
                result = self.handler(event)
            except Exception as exc:
                failed = dict(receipt, status="FAILED", error=type(exc).__name__,
                              processed_at=time.time())
                self.store.put(self.COLLECTION, obj_id, failed)
                raise
            safe = _json_safe(result)
            self.store.put(
                self.COLLECTION, obj_id,
                dict(receipt, status="DONE", result=safe, processed_at=time.time()),
            )
            return {"event_id": event_id, "duplicate": False, "status": "DONE", "result": safe}


__all__ = [
    "OutboxRelay",
    "EventBus",
    "PublishError",
    "DeduplicatingConsumer",
    "DurableOutboxConsumer",
    "SideEffectLedger",
]
