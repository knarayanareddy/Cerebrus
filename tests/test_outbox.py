"""Outbox relay and event bus tests (SQLite always; PostgreSQL when available)."""
from __future__ import annotations

import unittest

from aegis.models import new_id
from aegis.outbox import DeduplicatingConsumer, EventBus, OutboxRelay, PublishError
from aegis.store import Store
from tests.pg_support import pg_dsn


class SqliteOutboxTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)

    def _append(self, count: int, eng: str | None = None) -> list[str]:
        event_ids = []
        for i in range(count):
            event = {
                "event_id": new_id("evt"),
                "engagement_id": eng or f"eng_{i}",
                "type": "run.created" if i == 0 else "objective.started",
                "payload": {"i": i},
            }
            self.store.append_event(event)
            event_ids.append(event["event_id"])
        return event_ids

    def test_relay_backend_and_pending(self):
        relay = OutboxRelay(self.store)
        self.assertEqual(relay.backend, "events")
        event_ids = self._append(2)
        pending = relay.pending()
        self.assertEqual([p["event_id"] for p in pending], event_ids)
        self.assertEqual([p["event"]["payload"]["i"] for p in pending], [0, 1])
        self.assertEqual(pending[0]["seq"], 1)

    def test_ack_persists_cursor_across_relays(self):
        event_ids = self._append(2)
        relay = OutboxRelay(self.store)
        pending = relay.pending()
        relay.ack(pending[0])
        self.assertEqual([p["event_id"] for p in relay.pending()], [event_ids[1]])
        # A fresh relay on the same store sees the persisted cursor.
        fresh = OutboxRelay(self.store)
        self.assertEqual([p["event_id"] for p in fresh.pending()], [event_ids[1]])
        fresh.ack(event_ids[1])
        self.assertEqual(fresh.pending(), [])
        fresh.ack(event_ids[0])  # never moves the cursor backwards
        self.assertEqual(fresh.pending(), [])

    def test_bus_pump_delivers_once_and_acks(self):
        event_ids = self._append(3)
        relay = OutboxRelay(self.store)
        bus = EventBus()
        sub = bus.subscribe()
        consumer = DeduplicatingConsumer()
        summary = bus.pump(relay)
        self.assertEqual(summary["published"], 3)
        self.assertEqual(summary["failed"], 0)
        self.assertEqual(consumer.drain(sub), 3)
        self.assertEqual([e["event_id"] for e in consumer.events], event_ids)
        # A second pump finds nothing new.
        self.assertEqual(bus.pump(relay)["published"], 0)
        self.assertEqual(relay.pending(), [])

    def test_publish_failure_retries_and_consumer_dedups(self):
        event_ids = self._append(2)
        relay = OutboxRelay(self.store)
        bus = EventBus()
        sub = bus.subscribe(maxsize=1)
        consumer = DeduplicatingConsumer()
        first = bus.pump(relay)
        self.assertEqual(first["published"], 1)
        self.assertEqual(first["failed"], 1)
        self.assertTrue(first["stopped"])
        # First event delivered once; second still pending.
        self.assertEqual(consumer.drain(sub), 1)
        self.assertEqual([p["event_id"] for p in relay.pending()], [event_ids[1]])
        second = bus.pump(relay)
        self.assertEqual(second["published"], 1)
        self.assertEqual(second["failed"], 0)
        self.assertEqual(consumer.drain(sub), 1)
        self.assertEqual([e["event_id"] for e in consumer.events], event_ids)
        self.assertEqual(relay.pending(), [])

    def test_publish_raises_when_full(self):
        bus = EventBus()
        sub = bus.subscribe(maxsize=1)
        bus.publish({"event_id": "evt_1"})
        with self.assertRaises(PublishError):
            bus.publish({"event_id": "evt_2"})
        self.assertEqual(sub.qsize(), 1)

    def test_consumer_dedups_and_unsubscribe(self):
        bus = EventBus()
        sub = bus.subscribe()
        consumer = DeduplicatingConsumer()
        bus.publish({"event_id": "evt_dup", "type": "run.created"})
        bus.publish({"event_id": "evt_dup", "type": "run.created"})
        bus.publish({"event_id": "evt_new", "type": "run.completed"})
        self.assertEqual(consumer.drain(sub), 2)
        self.assertEqual(len(consumer.events), 2)
        bus.unsubscribe(sub)
        self.assertEqual(bus.subscriber_count, 0)
        self.assertEqual(bus.publish({"event_id": "evt_none"}), 0)

    def test_no_subscribers_still_acks(self):
        self._append(1)
        relay = OutboxRelay(self.store)
        summary = EventBus().pump(relay)
        self.assertEqual(summary["published"], 1)
        self.assertEqual(relay.pending(), [])


class PgOutboxTests(unittest.TestCase):
    dsn: str | None = None

    @classmethod
    def setUpClass(cls):
        cls.dsn = pg_dsn()
        if cls.dsn is None:
            raise unittest.SkipTest("PostgreSQL test server unavailable")

    def setUp(self):
        from aegis.pgstore import PostgresStore

        self.store = PostgresStore(self.dsn)
        self.addCleanup(self.store.close)
        # Drain unrelated unpublished events so assertions are deterministic.
        for row in self.store.outbox_events(limit=10000, unpublished_only=True):
            self.store.mark_outbox_published(row["seq"])

    def _append(self, count: int) -> list[str]:
        event_ids = []
        for i in range(count):
            event_id = new_id("evt")
            self.store.append_event(
                {"event_id": event_id, "engagement_id": new_id("eng"), "type": "run.created", "payload": {"i": i}}
            )
            event_ids.append(event_id)
        return event_ids

    def test_relay_uses_outbox_and_ack(self):
        relay = OutboxRelay(self.store)
        self.assertEqual(relay.backend, "postgres")
        event_ids = self._append(2)
        pending = relay.pending()
        self.assertEqual([p["event_id"] for p in pending], event_ids)
        relay.ack(pending[0])
        remaining = relay.pending()
        self.assertEqual([p["event_id"] for p in remaining], [event_ids[1]])
        relay.ack(remaining[0])
        self.assertEqual(relay.pending(), [])
        rows = self.store.outbox_events(limit=1000, unpublished_only=False)
        ours = [r for r in rows if r["event_id"] in event_ids]
        self.assertEqual(len(ours), 2)
        self.assertTrue(all(r["published_at"] is not None for r in ours))

    def test_bus_pump_and_failure_retry(self):
        event_ids = self._append(2)
        relay = OutboxRelay(self.store)
        bus = EventBus()
        sub = bus.subscribe(maxsize=1)
        consumer = DeduplicatingConsumer()
        first = bus.pump(relay)
        self.assertEqual(first["published"], 1)
        self.assertEqual(first["failed"], 1)
        self.assertEqual(consumer.drain(sub), 1)
        pending = relay.pending()
        self.assertEqual([p["event_id"] for p in pending], [event_ids[1]])
        second = bus.pump(relay)
        self.assertEqual(second["published"], 1)
        self.assertEqual(consumer.drain(sub), 1)
        self.assertEqual([e["event_id"] for e in consumer.events], event_ids)
        self.assertEqual(relay.pending(), [])


if __name__ == "__main__":
    unittest.main()
