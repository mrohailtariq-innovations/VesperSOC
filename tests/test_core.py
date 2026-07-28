"""
tests/test_core.py

Covers core/event_bus.py and core/event_store.py - both fully
cross-platform, no Windows-only dependencies.
"""

import threading

import pytest

from core.event_bus import EventBus, make_event
from core.event_store import EventStore


def test_event_bus_basic_fifo():
    bus = EventBus(max_size=5)
    for i in range(3):
        bus.publish(make_event("test", "unit_test", "info", {"i": i}))
    assert bus.qsize() == 3
    ev = bus.consume(timeout=1)
    assert ev["details"]["i"] == 0


def test_event_bus_drops_oldest_when_full():
    bus = EventBus(max_size=3)
    for i in range(6):
        bus.publish(make_event("test", "overflow_test", "info", {"i": i}))
    assert bus.qsize() == 3
    assert bus.dropped_count == 3
    first = bus.consume(timeout=1)
    assert first["details"]["i"] == 3  # oldest 3 were dropped, newest 3 survive


def test_event_bus_thread_safe_under_concurrent_producers():
    bus = EventBus(max_size=1000)

    def producer(n):
        for i in range(n):
            bus.publish(make_event("test", "concurrency_test", "info", {"i": i}))

    threads = [threading.Thread(target=producer, args=(100,)) for _ in range(5)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert bus.qsize() == 500


def test_event_store_insert_and_retrieve(tmp_path):
    store = EventStore(str(tmp_path / "test.db"))
    for i in range(10):
        store.insert_event(make_event("event_log", "test_event", "medium", {"n": i}))
    recent = store.get_recent_events(limit=5)
    assert len(recent) == 5
    store.close()


def test_event_store_alert_dedup_on_duplicate_id(tmp_path):
    store = EventStore(str(tmp_path / "test.db"))
    alert = {
        "id": "alert-1", "timestamp": "2026-07-25T00:00:00Z", "rule_id": "test_rule",
        "title": "Test alert", "description": "desc", "mitre_technique": "T1000",
        "severity": "high", "source_event_id": None, "group_key": "1.2.3.4", "details": {"x": 1},
    }
    store.insert_alert(alert)
    store.insert_alert(alert)  # duplicate id, must be ignored
    assert len(store.get_recent_alerts(limit=10)) == 1
    store.close()


def test_event_store_severity_aggregation(tmp_path):
    store = EventStore(str(tmp_path / "test.db"))
    for i, sev in enumerate(["high", "high", "critical", "low"]):
        store.insert_alert({
            "id": f"a{i}", "timestamp": "2026-07-25T00:00:00Z", "rule_id": "r",
            "title": "t", "description": "d", "mitre_technique": None,
            "severity": sev, "source_event_id": None, "group_key": None, "details": {},
        })
    counts = store.get_alert_counts_by_severity()
    assert counts["high"] == 2
    assert counts["critical"] == 1
    store.close()


def test_event_store_concurrent_writers(tmp_path):
    store = EventStore(str(tmp_path / "test.db"))

    def writer(n):
        for i in range(n):
            store.insert_event(make_event("network", "concurrent_write_test", "info", {"i": i}))

    threads = [threading.Thread(target=writer, args=(50,)) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    total = store.count_events_since("2020-01-01T00:00:00")
    assert total == 200
    store.close()


def test_event_store_windowed_query_respects_upper_bound(tmp_path):
    store = EventStore(str(tmp_path / "test.db"))
    ev1 = make_event("event_log", "e1", "low", {})
    ev1["timestamp"] = "2026-07-25T10:00:00+00:00"
    ev2 = make_event("event_log", "e2", "low", {})
    ev2["timestamp"] = "2026-07-25T10:00:30+00:00"
    store.insert_event(ev1)
    store.insert_event(ev2)
    # window [10:00:00, 10:00:15) should only catch ev1
    windowed = store.get_events_since_for_features("2026-07-25T10:00:00+00:00", "2026-07-25T10:00:15+00:00")
    assert len(windowed) == 1
    store.close()
