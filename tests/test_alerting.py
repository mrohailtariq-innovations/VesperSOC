"""
tests/test_alerting.py

Covers alerting/alert_manager.py - dedup/cooldown, persistence, severity
gating, and resilience to a broken notifier.
"""

import time
import uuid

import pytest

from core.event_store import EventStore
from alerting.alert_manager import AlertManager


def make_alert(rule_id="test_rule", group_key="alice", severity="high"):
    return {
        "id": str(uuid.uuid4()), "timestamp": "2026-07-25T00:00:00Z",
        "rule_id": rule_id, "title": "Test alert", "description": "desc",
        "mitre_technique": "T1000", "severity": severity, "source_event_id": None,
        "group_key": group_key, "details": {},
    }


def test_first_alert_fires_stored_and_notified(tmp_path):
    store = EventStore(str(tmp_path / "t.db"))
    notified = []
    mgr = AlertManager(store, cooldown_seconds=2, notify_min_severity="high",
                        notifier_fn=lambda a: notified.append(a))
    assert mgr.process(make_alert()) is True
    assert len(store.get_recent_alerts()) == 1
    assert len(notified) == 1
    store.close()


def test_duplicate_within_cooldown_suppressed(tmp_path):
    store = EventStore(str(tmp_path / "t.db"))
    mgr = AlertManager(store, cooldown_seconds=5, notify_min_severity="high")
    assert mgr.process(make_alert(group_key="alice")) is True
    assert mgr.process(make_alert(group_key="alice")) is False
    assert len(store.get_recent_alerts()) == 1
    store.close()


def test_different_group_key_not_suppressed(tmp_path):
    store = EventStore(str(tmp_path / "t.db"))
    mgr = AlertManager(store, cooldown_seconds=5, notify_min_severity="high")
    mgr.process(make_alert(group_key="alice"))
    assert mgr.process(make_alert(group_key="bob")) is True
    assert len(store.get_recent_alerts()) == 2
    store.close()


def test_fires_again_after_cooldown_expires(tmp_path):
    store = EventStore(str(tmp_path / "t.db"))
    mgr = AlertManager(store, cooldown_seconds=1, notify_min_severity="high")
    mgr.process(make_alert(group_key="alice"))
    time.sleep(1.1)
    assert mgr.process(make_alert(group_key="alice")) is True
    store.close()


def test_low_severity_does_not_notify(tmp_path):
    store = EventStore(str(tmp_path / "t.db"))
    notified = []
    mgr = AlertManager(store, cooldown_seconds=1, notify_min_severity="high",
                        notifier_fn=lambda a: notified.append(a))
    mgr.process(make_alert(severity="low"))
    assert len(notified) == 0
    store.close()


def test_broken_notifier_does_not_crash_processing(tmp_path):
    store = EventStore(str(tmp_path / "t.db"))

    def broken(_alert):
        raise RuntimeError("simulated failure")

    mgr = AlertManager(store, cooldown_seconds=1, notify_min_severity="high", notifier_fn=broken)
    assert mgr.process(make_alert(severity="critical")) is True
    assert len(store.get_recent_alerts()) == 1
    store.close()
