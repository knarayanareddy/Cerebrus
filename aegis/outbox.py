"""Transactional-outbox relay and in-process event bus.

``OutboxRelay`` works with :class:`aegis.pgstore.PostgresStore` (table ``outbox``,
acks persisted with ``mark_outbox_published``) and with the SQLite
:class:`aegis.store.Store` (falls back to its ``events`` table and persists a
cursor document in collection ``outbox``).  Delivery is at-least-once: the relay
acks only after ``EventBus.publish`` succeeds, and consumers deduplicate by
``event_id``.
"""
from __future__ import annotations

import queue
from typing import Any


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
    """In-process fan-out to subscriber queues.  Caller pumps; no threads."""

    def __init__(self):
        self._subscribers: list[queue.Queue] = []

    def subscribe(self, maxsize: int = 0) -> queue.Queue:
        sub: queue.Queue = queue.Queue(maxsize=maxsize)
        self._subscribers.append(sub)
        return sub

    def unsubscribe(self, sub: queue.Queue) -> None:
        try:
            self._subscribers.remove(sub)
        except ValueError:
            pass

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


__all__ = ["OutboxRelay", "EventBus", "PublishError", "DeduplicatingConsumer"]
