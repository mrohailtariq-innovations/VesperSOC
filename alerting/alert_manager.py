"""
alerting/alert_manager.py

Receives alert dicts from the rule engine and anomaly engine and decides
what actually reaches the analyst (you):

1. Cooldown/dedup - the same rule firing repeatedly for the same
   group_key (e.g. brute_force_logon for the same account, re-triggered
   every single failed logon once the threshold is already crossed) would
   otherwise flood the dashboard. We suppress repeats of the same
   (rule_id, group_key) within `cooldown_seconds`.
2. Persistence - every alert that survives dedup is written to SQLite via
   EventStore, immediately, so nothing is lost if the tool crashes or the
   TUI is closed.
3. Desktop notification - only for severities at/above `notify_min_severity`,
   to avoid notification fatigue.
"""

import threading
import time
from typing import Callable, Optional

from core.event_store import EventStore
from core.logger import get_logger
from core.risk import SEVERITY_WEIGHT

logger = get_logger(__name__)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class AlertManager:
    def __init__(self, store: EventStore, cooldown_seconds: int = 120,
                 notify_min_severity: str = "high",
                 notifier_fn: Optional[Callable[[dict], None]] = None,
                 risk_callback: Optional[Callable[[dict], None]] = None):
        self._store = store
        self._cooldown_seconds = cooldown_seconds
        self._notify_min_rank = SEVERITY_RANK.get(notify_min_severity, 3)
        self._notifier_fn = notifier_fn
        self._risk_callback = risk_callback
        self._last_fired: dict = {}  # (rule_id, group_key) -> last-fired epoch seconds
        self._lock = threading.Lock()

    def _is_on_cooldown(self, rule_id: str, group_key: Optional[str]) -> bool:
        key = (rule_id, group_key or "")
        now = time.time()
        with self._lock:
            last = self._last_fired.get(key)
            if last is not None and (now - last) < self._cooldown_seconds:
                return True
            self._last_fired[key] = now
            return False

    def process(self, alert: dict) -> bool:
        """Returns True if the alert was actually raised (not suppressed by cooldown)."""
        if self._is_on_cooldown(alert["rule_id"], alert.get("group_key")):
            logger.debug("Alert '%s' (group=%s) suppressed - within cooldown window",
                         alert["rule_id"], alert.get("group_key"))
            return False

        severity = alert.get("severity", "info")
        try:
            confidence = max(0.0, min(1.0, float(alert.get("confidence", 1.0))))
        except (TypeError, ValueError):
            confidence = 1.0
        alert.setdefault("confidence", confidence)
        alert.setdefault("risk_contribution", round(SEVERITY_WEIGHT.get(severity, 0) * confidence))
        alert.setdefault("status", "new")
        self._store.insert_alert(alert)
        logger.warning("ALERT [%s] %s - %s", severity.upper(), alert["title"],
                       alert.get("mitre_technique", ""))
        if self._risk_callback:
            try:
                self._risk_callback(alert)
            except Exception:
                logger.exception("Risk update failed (non-fatal; alert was stored)")

        severity_rank = SEVERITY_RANK.get(alert["severity"], 0)
        if severity_rank >= self._notify_min_rank and self._notifier_fn:
            try:
                self._notifier_fn(alert)
            except Exception:
                logger.exception("Desktop notification failed (non-fatal, alert was still logged/stored)")

        return True
