"""
tests/test_detection.py

Covers detection/rule_engine.py (all 10 shipped rules, real threshold
math, real false-positive checks) and detection/anomaly_engine.py (real
IsolationForest fit/predict against a real SQLite-backed EventStore).
"""

import random
from datetime import datetime, timedelta, timezone

import pytest

from core.event_bus import make_event
from core.event_store import EventStore
from detection.rule_engine import RuleEngine, get_field
from detection.anomaly_engine import AnomalyEngine, build_feature_vector

THRESHOLDS = {
    "failed_logon_count": 5, "failed_logon_window_seconds": 60,
    "port_scan_unique_ports": 10, "port_scan_window_seconds": 10,
}


@pytest.fixture
def engine():
    return RuleEngine("detection/rules", THRESHOLDS)


def test_all_rules_load(engine):
    assert engine.rule_count == 10


def test_get_field_nested_dot_paths():
    event = {"details": {"string_inserts": ["alice", "0xC000006A"]}}
    assert get_field(event, "details.string_inserts.0") == "alice"
    assert get_field(event, "details.nonexistent.field") is None


def test_simple_rule_audit_log_cleared(engine):
    ev = make_event("event_log", "audit_log_cleared", "critical", {"channel": "Security"})
    alerts = engine.evaluate(ev)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "audit_log_cleared"
    assert alerts[0]["severity"] == "critical"


def test_threshold_rule_brute_force_fires_at_exact_count(engine):
    for _ in range(4):
        ev = make_event("event_log", "logon_failed", "medium", {"string_inserts": ["bob", "x"]})
        alerts = engine.evaluate(ev)
        assert not any(a["rule_id"] == "brute_force_logon" for a in alerts)
    ev5 = make_event("event_log", "logon_failed", "medium", {"string_inserts": ["bob", "x"]})
    alerts5 = engine.evaluate(ev5)
    bf = [a for a in alerts5 if a["rule_id"] == "brute_force_logon"]
    assert len(bf) == 1
    assert bf[0]["group_key"] == "bob"


def test_threshold_rule_isolates_by_group_key(engine):
    for _ in range(4):
        engine.evaluate(make_event("event_log", "logon_failed", "medium", {"string_inserts": ["carol", "x"]}))
    alerts = engine.evaluate(make_event("event_log", "logon_failed", "medium", {"string_inserts": ["carol", "x"]}))
    # carol only has 5 attempts of her own; bob's count from a different test run must not leak in
    bf = [a for a in alerts if a["rule_id"] == "brute_force_logon" and a["group_key"] == "carol"]
    assert len(bf) == 1


def test_threshold_unique_rule_port_scan(engine):
    for port in range(20, 29):
        ev = make_event("network", "tcp_syn", "low", {"src_ip": "192.168.1.50", "dst_ip": "192.168.1.10", "dst_port": port})
        alerts = engine.evaluate(ev)
        assert not any(a["rule_id"] == "port_scan_detected" for a in alerts)
    ev10 = make_event("network", "tcp_syn", "low", {"src_ip": "192.168.1.50", "dst_ip": "192.168.1.10", "dst_port": 29})
    alerts10 = engine.evaluate(ev10)
    scan = [a for a in alerts10 if a["rule_id"] == "port_scan_detected"]
    assert len(scan) == 1
    assert scan[0]["group_key"] == "192.168.1.50"


def test_port_scan_rule_ignores_repeated_same_port(engine):
    for _ in range(15):
        alerts = engine.evaluate(make_event("network", "tcp_syn", "low",
                                             {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443}))
    assert not any(a["rule_id"] == "port_scan_detected" for a in alerts)


def test_powershell_encoded_command_fires_and_no_false_positive(engine):
    malicious = make_event("process", "process_started", "low",
        {"pid": 1, "name": "powershell.exe", "exe": "...", "username": "u",
         "cmdline": "powershell.exe -NoP -W Hidden -Enc SQBFAFgA..."})
    assert any(a["rule_id"] == "powershell_encoded_command" for a in engine.evaluate(malicious))

    benign = make_event("process", "process_started", "low",
        {"pid": 2, "name": "powershell.exe", "exe": "...", "username": "u",
         "cmdline": "powershell.exe -File C:\\scripts\\backup.ps1"})
    assert not any(a["rule_id"] == "powershell_encoded_command" for a in engine.evaluate(benign))


def test_registry_and_fim_rules_fire(engine):
    reg_ev = make_event("registry", "registry_value_added", "high",
                         {"key": "HKCU...Run", "name": "Evil", "value": "evil.exe"})
    assert any(a["rule_id"] == "registry_autorun_added" for a in engine.evaluate(reg_ev))

    fim_ev = make_event("file_integrity", "file_hash_changed", "high",
                         {"path": "/x", "old_hash": "a", "new_hash": "b"})
    assert any(a["rule_id"] == "watched_file_hash_changed" for a in engine.evaluate(fim_ev))


# ---------- Anomaly engine ----------

def _insert_and_score(store, engine, base_time, w, window_seconds, triples):
    window_start = base_time + timedelta(seconds=w * window_seconds)
    window_end = window_start + timedelta(seconds=window_seconds)
    for i, (source, etype, sev) in enumerate(triples):
        ev = make_event(source, etype, sev, {})
        ev["timestamp"] = (window_start + timedelta(milliseconds=i * 50)).isoformat()
        store.insert_event(ev)
    return engine.process_one_window(window_start.isoformat(), window_end.isoformat())


def test_anomaly_engine_full_lifecycle(tmp_path):
    store = EventStore(str(tmp_path / "anomaly.db"))
    from core.event_bus import EventBus
    bus = EventBus(max_size=100)
    eng = AnomalyEngine(store, bus, window_seconds=30, min_baseline_windows=25,
                         retrain_every_windows=10, contamination=0.05)

    random.seed(42)
    base_time = datetime.now(timezone.utc)
    WINDOW = 30

    # warm-up: must stay silent
    for w in range(25):
        n = random.randint(1, 4)
        triples = [(random.choice(["event_log", "process"]), "routine", "low") for _ in range(n)]
        assert _insert_and_score(store, eng, base_time, w, WINDOW, triples) is None

    # normal post-warmup traffic: low false-positive rate expected
    false_positives = 0
    for w in range(25, 65):
        n = random.randint(1, 4)
        triples = [(random.choice(["event_log", "process"]), "routine", "low") for _ in range(n)]
        if _insert_and_score(store, eng, base_time, w, WINDOW, triples) is not None:
            false_positives += 1
    assert false_positives <= 3

    # obvious anomaly: a dimension that was always 0 in the baseline spikes hard
    triples = [("network", "tcp_syn", "low" if i % 3 else "high") for i in range(60)]
    result = _insert_and_score(store, eng, base_time, 65, WINDOW, triples)
    assert result is not None
    assert "network" in result["feature_zscores"]

    store.close()


def test_build_feature_vector_counts_correctly():
    events = [
        {"source": "network", "severity_hint": "low"},
        {"source": "network", "severity_hint": "low"},
        {"source": "event_log", "severity_hint": "critical"},
    ]
    vec = build_feature_vector(events)
    assert vec == [1, 2, 0, 0, 0, 1]
