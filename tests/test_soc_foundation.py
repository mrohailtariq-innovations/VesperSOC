import json

import pytest

from ai.openrouter import RateLimitExceeded, RateLimiter, sanitize_for_ai
from core.audit import run_audit
from core.config import load_config, public_config
from core.event_store import EventStore
from core.report import write_report
from core.risk import calculate_risk


def test_config_load_resolves_paths_and_never_exposes_secret(tmp_path, monkeypatch):
    config_file = tmp_path / "config.yaml"
    config_file.write_text("general:\n  db_path: data/test.db\nai:\n  enabled: true\n", encoding="utf-8")
    monkeypatch.setenv("OPENROUTER_API_KEY", "secret-that-must-not-print")
    config = load_config(config_file, tmp_path)
    assert config["general"]["db_path"] == str(tmp_path / "data/test.db")
    rendered = json.dumps(public_config(config))
    assert "secret-that-must-not-print" not in rendered
    assert public_config(config)["ai"]["api_key_configured"] is True


def test_event_store_alert_lifecycle_risk_and_report(tmp_path):
    store = EventStore(str(tmp_path / "soc.db"))
    alert = {
        "id": "alert-1", "timestamp": "2026-08-20T00:00:00+00:00", "rule_id": "rule-1",
        "title": "Test finding", "description": "Evidence-backed test finding", "severity": "high",
        "confidence": 0.8, "evidence": {"source": "unit-test"}, "recommendation": "Investigate",
    }
    store.insert_alert(alert)
    stored = store.get_alert("alert-1")
    assert stored["evidence"] == {"source": "unit-test"}
    assert stored["status"] == "new"
    assert store.update_alert_status("alert-1", "acknowledged") is True
    assert store.get_alert("alert-1")["status"] == "acknowledged"
    snapshot = calculate_risk(store.get_recent_alerts(10))
    assert snapshot.score > 0 and snapshot.level in {"low", "medium", "high", "critical"}
    output = write_report(store, tmp_path / "report.json", "json")
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["alert_count"] == 1
    store.close()


def test_audit_reports_platform_limitations_without_fabricating(tmp_path):
    store = EventStore(str(tmp_path / "audit.db"))
    result = run_audit(store, {"general": {}})
    assert result["checks"]
    assert all("message" in check for check in result["checks"])
    if result["platform"].split()[0] != "Windows":
        assert any(check["state"] == "unavailable" for check in result["checks"])
    assert len(store.get_audit_findings()) == len(result["findings"])
    store.close()


def test_ai_redaction_and_rate_limit():
    value = sanitize_for_ai({"password": "hidden", "nested": [{"api_key": "hidden"}], "message": "safe"})
    assert value["password"] == "[REDACTED]"
    assert value["nested"][0]["api_key"] == "[REDACTED]"
    limiter = RateLimiter(per_minute=1, per_hour=2, daily_limit=2)
    limiter.acquire()
    with pytest.raises(RateLimitExceeded):
        limiter.acquire()
