"""
core/event_store.py

All events and alerts are persisted to SQLite immediately rather than kept
in Python lists. This is the key decision that keeps memory bounded on an
8GB host no matter how long the tool runs - the TUI and detection engine
query small, recent slices from disk instead of holding full history live.

Every write goes through a single lock because sqlite3 connections are not
safe to use concurrently from multiple threads without serialization, even
with check_same_thread=False.
"""

import json
import sqlite3
import threading
from typing import Optional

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
    details_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
"""


class EventStore:
    def __init__(self, db_path: str):
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()
        logger.info("Event store initialized at %s", db_path)

    # ---------- writes ----------

    def insert_event(self, event: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO events (id, timestamp, source, event_type, severity_hint, details_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    event["id"],
                    event["timestamp"],
                    event["source"],
                    event["event_type"],
                    event["severity_hint"],
                    json.dumps(event.get("details", {})),
                ),
            )
            self._conn.commit()

    def insert_alert(self, alert: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO alerts "
                "(id, timestamp, rule_id, title, description, mitre_technique, severity, "
                " source_event_id, group_key, details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    alert["id"],
                    alert["timestamp"],
                    alert["rule_id"],
                    alert["title"],
                    alert["description"],
                    alert.get("mitre_technique"),
                    alert["severity"],
                    alert.get("source_event_id"),
                    alert.get("group_key"),
                    json.dumps(alert.get("details", {})),
                ),
            )
            self._conn.commit()

    # ---------- reads ----------

    def get_recent_events(self, limit: int = 200, source: Optional[str] = None) -> list:
        with self._lock:
            if source:
                cur = self._conn.execute(
                    "SELECT * FROM events WHERE source = ? ORDER BY timestamp DESC LIMIT ?",
                    (source, limit),
                )
            else:
                cur = self._conn.execute(
                    "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)
                )
            return [dict(row) for row in cur.fetchall()]

    def get_recent_alerts(self, limit: int = 100) -> list:
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
            )
            return [dict(row) for row in cur.fetchall()]

    def count_events_since(self, since_iso: str, source: Optional[str] = None) -> int:
        with self._lock:
            if source:
                cur = self._conn.execute(
                    "SELECT COUNT(*) as c FROM events WHERE timestamp >= ? AND source = ?",
                    (since_iso, source),
                )
            else:
                cur = self._conn.execute(
                    "SELECT COUNT(*) as c FROM events WHERE timestamp >= ?", (since_iso,)
                )
            return cur.fetchone()["c"]

    def get_alert_counts_by_severity(self) -> dict:
        with self._lock:
            cur = self._conn.execute(
                "SELECT severity, COUNT(*) as c FROM alerts GROUP BY severity"
            )
            return {row["severity"]: row["c"] for row in cur.fetchall()}

    def get_events_since_for_features(self, since_iso: str, until_iso: Optional[str] = None) -> list:
        """Used by the anomaly engine to build a feature vector for one time
        window. `until_iso` is optional but should always be passed by the
        anomaly engine in practice - an explicit upper bound makes this
        query correct regardless of insertion order or how it's called
        (e.g. re-analyzing historical data later), rather than silently
        relying on "no future events exist yet" being true at call time."""
        with self._lock:
            if until_iso:
                cur = self._conn.execute(
                    "SELECT source, event_type, severity_hint FROM events WHERE timestamp >= ? AND timestamp < ?",
                    (since_iso, until_iso),
                )
            else:
                cur = self._conn.execute(
                    "SELECT source, event_type, severity_hint FROM events WHERE timestamp >= ?",
                    (since_iso,),
                )
            return [dict(row) for row in cur.fetchall()]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
