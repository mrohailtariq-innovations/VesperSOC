"""Local SQLite persistence for telemetry, findings, alerts, and risk history.

The database is local by default and is the authoritative source used by both
CLI/TUI views and report generation. Schema changes are additive so existing
`soc.db` files remain usable.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from core.logger import get_logger

logger = get_logger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity_hint TEXT NOT NULL,
    details_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    mitre_technique TEXT,
    severity TEXT NOT NULL,
    source_event_id TEXT,
    group_key TEXT,
    details_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    category TEXT NOT NULL DEFAULT 'detection',
    confidence REAL NOT NULL DEFAULT 0.0,
    risk_contribution INTEGER NOT NULL DEFAULT 0,
    affected_user TEXT,
    affected_process TEXT,
    affected_ip TEXT,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    recommendation TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

CREATE TABLE IF NOT EXISTS audit_findings (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
);
CREATE INDEX IF NOT EXISTS idx_audit_findings_timestamp ON audit_findings(timestamp);

CREATE TABLE IF NOT EXISTS risk_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    score INTEGER NOT NULL,
    level TEXT NOT NULL,
    reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_risk_history_timestamp ON risk_history(timestamp);
"""


def _json(value: Any) -> str:
    return json.dumps(value if value is not None else {}, ensure_ascii=False, default=str)


class EventStore:
    def __init__(self, db_path: str):
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)
            self._migrate_alert_columns()
            self._conn.commit()
        logger.info("Event store initialized at %s", db_path)

    def _migrate_alert_columns(self) -> None:
        existing = {row[1] for row in self._conn.execute("PRAGMA table_info(alerts)").fetchall()}
        migrations = {
            "status": "TEXT NOT NULL DEFAULT 'new'",
            "category": "TEXT NOT NULL DEFAULT 'detection'",
            "confidence": "REAL NOT NULL DEFAULT 0.0",
            "risk_contribution": "INTEGER NOT NULL DEFAULT 0",
            "affected_user": "TEXT",
            "affected_process": "TEXT",
            "affected_ip": "TEXT",
            "evidence_json": "TEXT NOT NULL DEFAULT '{}'",
            "recommendation": "TEXT NOT NULL DEFAULT ''",
        }
        for column, definition in migrations.items():
            if column not in existing:
                self._conn.execute(f"ALTER TABLE alerts ADD COLUMN {column} {definition}")

    # ---------- writes ----------
    def insert_event(self, event: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO events (id, timestamp, source, event_type, severity_hint, details_json) VALUES (?, ?, ?, ?, ?, ?)",
                (event["id"], event["timestamp"], event["source"], event["event_type"], event["severity_hint"], _json(event.get("details", {}))),
            )
            self._conn.commit()

    def insert_alert(self, alert: dict) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT OR IGNORE INTO alerts
                (id, timestamp, rule_id, title, description, mitre_technique, severity,
                 source_event_id, group_key, details_json, status, category, confidence,
                 risk_contribution, affected_user, affected_process, affected_ip,
                 evidence_json, recommendation)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    alert["id"], alert["timestamp"], alert["rule_id"], alert["title"], alert["description"],
                    alert.get("mitre_technique"), alert["severity"], alert.get("source_event_id"),
                    alert.get("group_key"), _json(alert.get("details", {})), alert.get("status", "new"),
                    alert.get("category", "detection"), float(alert.get("confidence", 0.0)),
                    int(alert.get("risk_contribution", 0)), alert.get("affected_user"),
                    alert.get("affected_process"), alert.get("affected_ip"), _json(alert.get("evidence", {})),
                    alert.get("recommendation", ""),
                ),
            )
            self._conn.commit()

    def update_alert_status(self, alert_id: str, status: str) -> bool:
        allowed = {"new", "acknowledged", "investigating", "resolved", "false_positive"}
        if status not in allowed:
            raise ValueError(f"Invalid alert status: {status}")
        with self._lock:
            cur = self._conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
            self._conn.commit()
            return cur.rowcount > 0

    def insert_audit_finding(self, finding: dict) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO audit_findings
                (id, timestamp, category, severity, title, description, evidence_json, recommendation, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (finding["id"], finding["timestamp"], finding["category"], finding["severity"], finding["title"],
                 finding["description"], _json(finding.get("evidence", {})), finding.get("recommendation", ""),
                 finding.get("status", "open")),
            )
            self._conn.commit()

    def record_risk(self, score: int, level: str, reason: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO risk_history (timestamp, score, level, reason) VALUES (?, ?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), int(score), level, reason),
            )
            self._conn.commit()

    def apply_retention(self, retention_days: int) -> dict[str, int]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        counts = {}
        with self._lock:
            for table in ("events", "alerts", "audit_findings", "risk_history"):
                timestamp_column = "timestamp"
                cur = self._conn.execute(f"DELETE FROM {table} WHERE {timestamp_column} < ?", (cutoff,))
                counts[table] = cur.rowcount
            self._conn.commit()
        return counts

    # ---------- reads ----------
    @staticmethod
    def _limit(limit: int) -> int:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10000:
            raise ValueError("limit must be an integer from 1 to 10000")
        return limit

    @staticmethod
    def _decode_rows(rows: list[sqlite3.Row]) -> list[dict]:
        output = []
        for row in rows:
            item = dict(row)
            for source, target in (("details_json", "details"), ("evidence_json", "evidence")):
                if source in item:
                    try:
                        item[target] = json.loads(item.pop(source) or "{}")
                    except json.JSONDecodeError:
                        item[target] = {}
            output.append(item)
        return output

    def get_recent_events(self, limit: int = 200, source: Optional[str] = None) -> list:
        limit = self._limit(limit)
        with self._lock:
            if source:
                cur = self._conn.execute("SELECT * FROM events WHERE source = ? ORDER BY timestamp DESC LIMIT ?", (source, limit))
            else:
                cur = self._conn.execute("SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,))
            return self._decode_rows(cur.fetchall())

    def get_recent_alerts(self, limit: int = 100, status: Optional[str] = None) -> list:
        limit = self._limit(limit)
        with self._lock:
            if status:
                cur = self._conn.execute("SELECT * FROM alerts WHERE status = ? ORDER BY timestamp DESC LIMIT ?", (status, limit))
            else:
                cur = self._conn.execute("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,))
            return self._decode_rows(cur.fetchall())

    def get_alert(self, alert_id: str) -> Optional[dict]:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,))
            rows = cur.fetchall()
            return self._decode_rows(rows)[0] if rows else None

    def get_audit_findings(self, limit: int = 500) -> list[dict]:
        limit = self._limit(limit)
        with self._lock:
            cur = self._conn.execute("SELECT * FROM audit_findings ORDER BY timestamp DESC LIMIT ?", (limit,))
            return self._decode_rows(cur.fetchall())

    def get_risk_history(self, limit: int = 100) -> list[dict]:
        limit = self._limit(limit)
        with self._lock:
            cur = self._conn.execute("SELECT timestamp, score, level, reason FROM risk_history ORDER BY timestamp DESC LIMIT ?", (limit,))
            return [dict(row) for row in cur.fetchall()]

    def count_events_since(self, since_iso: str, source: Optional[str] = None) -> int:
        with self._lock:
            if source:
                cur = self._conn.execute("SELECT COUNT(*) as c FROM events WHERE timestamp >= ? AND source = ?", (since_iso, source))
            else:
                cur = self._conn.execute("SELECT COUNT(*) as c FROM events WHERE timestamp >= ?", (since_iso,))
            return cur.fetchone()["c"]

    def get_alert_counts_by_severity(self, active_only: bool = False) -> dict:
        with self._lock:
            query = "SELECT severity, COUNT(*) as c FROM alerts"
            params: tuple = ()
            if active_only:
                query += " WHERE status NOT IN ('resolved', 'false_positive')"
            query += " GROUP BY severity"
            cur = self._conn.execute(query, params)
            return {row["severity"]: row["c"] for row in cur.fetchall()}

    def get_events_since_for_features(self, since_iso: str, until_iso: Optional[str] = None) -> list:
        with self._lock:
            if until_iso:
                cur = self._conn.execute("SELECT source, event_type, severity_hint FROM events WHERE timestamp >= ? AND timestamp < ?", (since_iso, until_iso))
            else:
                cur = self._conn.execute("SELECT source, event_type, severity_hint FROM events WHERE timestamp >= ?", (since_iso,))
            return [dict(row) for row in cur.fetchall()]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
