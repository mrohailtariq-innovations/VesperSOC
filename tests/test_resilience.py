"""
tests/test_resilience.py

Covers the fixes made after real-world testing surfaced a critical bug:
the consumer thread had zero exception protection around per-event
processing, so a single malformed event would silently kill event
processing forever while the rest of the tool kept looking normal.

Also covers the crash-logging thread wrapper and the dashboard's live
collector-health reporting, which turns "silently dead" into "visibly
dead" for every background thread, not just the consumer.
"""

import threading
import time

import pytest

import main as main_module
from core.event_bus import EventBus, make_event
from core.event_store import EventStore
from detection.rule_engine import RuleEngine
from alerting.alert_manager import AlertManager
from collectors.file_integrity_collector import FileIntegrityCollector
from ui.dashboard import SocDashboard

THRESHOLDS = {
    "failed_logon_count": 5, "failed_logon_window_seconds": 60,
    "port_scan_unique_ports": 10, "port_scan_window_seconds": 10,
}


def test_consumer_loop_survives_a_malformed_event(tmp_path):
    """THE critical fix: a bad event must not permanently kill processing."""
    store = EventStore(str(tmp_path / "t.db"))
    bus = EventBus(max_size=100)
    rule_engine = RuleEngine("detection/rules", THRESHOLDS)
    alert_manager = AlertManager(store, cooldown_seconds=1, notify_min_severity="high")

    stop_event = threading.Event()
    t = threading.Thread(target=main_module.consumer_loop,
                          args=(bus, store, rule_engine, alert_manager, stop_event), daemon=True)
    t.start()

    # Missing "severity_hint" - insert_event will KeyError on this
    bus.publish({"id": "bad-1", "timestamp": "2026-07-27T00:00:00+00:00",
                 "source": "test", "event_type": "malformed", "details": {}})
    time.sleep(0.4)

    bus.publish(make_event("event_log", "audit_log_cleared", "critical", {"channel": "Security"}))
    time.sleep(0.8)

    stop_event.set()
    t.join(timeout=3)
    assert not t.is_alive()

    events = store.get_recent_events(limit=10)
    alerts = store.get_recent_alerts(limit=10)
    assert any(e["event_type"] == "audit_log_cleared" for e in events), \
        "consumer died after the bad event and never processed the good one that followed"
    assert any(a["rule_id"] == "audit_log_cleared" for a in alerts)
    store.close()


def test_run_with_crash_logging_catches_and_logs_top_level_crash(caplog):
    def crashes_immediately(stop_event):
        raise RuntimeError("simulated total collector failure")

    t = threading.Thread(target=main_module._run_with_crash_logging,
                          args=("FakeCollector", crashes_immediately, threading.Event()), daemon=True)
    with caplog.at_level("ERROR"):
        t.start()
        t.join(timeout=2)

    assert not t.is_alive()
    assert any("FakeCollector" in r.message and "CRASHED" in r.message for r in caplog.records)


def test_dashboard_health_line_distinguishes_dead_from_alive(tmp_path):
    store = EventStore(str(tmp_path / "t.db"))

    def crashes(stop_event):
        raise RuntimeError("boom")

    t_dead = threading.Thread(target=main_module._run_with_crash_logging,
                               args=("DeadOne", crashes, threading.Event()), daemon=True)
    stay_alive_event = threading.Event()
    t_alive = threading.Thread(target=lambda: stay_alive_event.wait(), name="AliveOne", daemon=True)
    t_dead.start(); t_alive.start()
    t_dead.join(timeout=2)
    time.sleep(0.1)

    app = SocDashboard(store, threads={"DeadOne": t_dead, "AliveOne": t_alive})
    health_line = app._render_health_line()
    assert "DOWN" in health_line and "DeadOne" in health_line
    assert "AliveOne" in health_line

    stay_alive_event.set()
    store.close()


def test_fim_collector_survives_one_bad_watched_path(tmp_path):
    good_dir = tmp_path / "good"
    good_dir.mkdir()
    (good_dir / "file.txt").write_text("hello")

    bad_path = "/root/not_writable_by_us/some_folder"

    bus = EventBus(max_size=50)
    collector = FileIntegrityCollector(bus, [bad_path, str(good_dir)])
    collector.start()  # must not raise

    time.sleep(0.3)
    (good_dir / "file.txt").write_text("hello - modified")
    time.sleep(0.6)
    collector.stop()

    events = []
    while bus.qsize() > 0:
        events.append(bus.consume(timeout=1))
    assert any(e["event_type"] == "file_hash_changed" for e in events), \
        "the good watched path should still work even though the bad one couldn't be created"
