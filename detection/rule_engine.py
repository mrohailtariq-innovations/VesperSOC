"""
detection/rule_engine.py

Loads YAML-defined detection rules and evaluates every event that comes
off the event bus against them.

SECURITY DECISION: rule conditions are a small structured matching schema
(exact-match fields + substring "contains" fields), NEVER Python eval() or
exec() on rule file contents. A rule engine that eval()s arbitrary
expressions from a YAML file is a classic "config file becomes a code
execution vector" anti-pattern - if these rule files were ever shared,
downloaded, or edited by something other than you, eval() would turn them
into an attack surface. Structured matching is slightly less flexible but
cannot execute arbitrary code, full stop.

Two rule types:
  - "simple": fires on a single event that matches `match` (+ optional
    `match_contains`).
  - "threshold": fires when N matching events sharing the same `group_by`
    value occur within `window_seconds` (e.g. 5 failed logons for the same
    account in 60 seconds -> brute force).
  - "threshold_unique": like threshold, but counts *unique values* of
    `unique_field` within the window instead of raw event count (e.g. 10
    unique destination ports from one source IP -> port scan).
"""

import glob
import os
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Dict, List, Optional

import yaml

from core.logger import get_logger

logger = get_logger(__name__)

REQUIRED_FIELDS = {"id", "title", "description", "severity", "match"}
VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def get_field(obj, path: str):
    """Pure function: dot-path lookup into nested dicts/lists.
    'details.string_inserts.0' -> obj['details']['string_inserts'][0]
    Returns None on any missing key/index instead of raising - a rule
    referencing a field that isn't present on this event type should just
    not match, not crash the whole engine."""
    current = obj
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, (list, tuple)):
            try:
                idx = int(part)
            except ValueError:
                return None
            current = current[idx] if 0 <= idx < len(current) else None
        else:
            return None
        if current is None:
            return None
    return current


def _matches_exact(event: dict, match: dict) -> bool:
    for path, expected in match.items():
        if get_field(event, path) != expected:
            return False
    return True


def _matches_contains(event: dict, contains: dict) -> bool:
    for path, substrings in contains.items():
        value = get_field(event, path)
        if value is None:
            return False
        value_str = str(value).lower()
        if not any(str(s).lower() in value_str for s in substrings):
            return False
    return True


def rule_matches_event(event: dict, rule: dict) -> bool:
    """Pure function: does this single event satisfy a rule's match criteria?
    (For threshold rules, satisfying `match` just means "counts toward the
    tally" - the count/window check happens separately in ThresholdTracker.)"""
    if not _matches_exact(event, rule.get("match", {})):
        return False
    contains = rule.get("match_contains")
    if contains and not _matches_contains(event, contains):
        return False
    return True


def load_rules(rules_dir: str, thresholds_config: Optional[dict] = None) -> List[dict]:
    """Loads every *.yaml file in rules_dir, validates required fields,
    applies config.yaml threshold/window overrides where a rule references
    them, and returns a flat list of rule dicts. Invalid individual rules
    are logged and skipped rather than crashing the whole tool."""
    thresholds_config = thresholds_config or {}
    rules = []
    for filepath in sorted(glob.glob(os.path.join(rules_dir, "*.yaml"))):
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                loaded = yaml.safe_load(f) or []
        except yaml.YAMLError as e:
            logger.error("Failed to parse rule file %s: %s", filepath, e)
            continue

        if not isinstance(loaded, list):
            logger.error("Rule file %s must contain a YAML list of rules - skipping", filepath)
            continue

        for rule in loaded:
            missing = REQUIRED_FIELDS - rule.keys()
            if missing:
                logger.error("Rule in %s missing required fields %s - skipping: %r", filepath, missing, rule.get("id"))
                continue
            if rule["severity"] not in VALID_SEVERITIES:
                logger.error("Rule '%s' has invalid severity '%s' - skipping", rule["id"], rule["severity"])
                continue

            if "config_threshold_key" in rule and rule["config_threshold_key"] in thresholds_config:
                rule["threshold_count"] = thresholds_config[rule["config_threshold_key"]]
            if "config_window_key" in rule and rule["config_window_key"] in thresholds_config:
                rule["window_seconds"] = thresholds_config[rule["config_window_key"]]

            rule.setdefault("type", "simple")
            rules.append(rule)

    logger.info("Loaded %d detection rules from %s", len(rules), rules_dir)
    return rules


def _parse_ts(iso_ts: str) -> float:
    return datetime.fromisoformat(iso_ts).timestamp()


class ThresholdTracker:
    """Sliding-window counter, keyed by (rule_id, group_key). Pure logic,
    no I/O - easy to unit test directly."""

    def __init__(self):
        self._windows: Dict[tuple, deque] = {}

    def record_and_check(self, rule_id: str, group_key: str, timestamp: float,
                          window_seconds: float, threshold_count: int,
                          unique_value=None) -> bool:
        key = (rule_id, group_key)
        dq = self._windows.setdefault(key, deque())
        dq.append((timestamp, unique_value))

        cutoff = timestamp - window_seconds
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        if unique_value is not None:
            count = len({v for _t, v in dq if v is not None})
        else:
            count = len(dq)
        return count >= threshold_count


class RuleEngine:
    def __init__(self, rules_dir: str, thresholds_config: Optional[dict] = None,
                 alerting_config: Optional[dict] = None):
        self._rules = load_rules(rules_dir, thresholds_config)
        self._tracker = ThresholdTracker()
        alerting_config = alerting_config or {}
        self._suppressed_rule_ids = set(alerting_config.get("suppressed_rule_ids", []))
        self._trusted_processes = {str(value).lower() for value in alerting_config.get("trusted_processes", [])}
        self._trusted_ips = {str(value) for value in alerting_config.get("trusted_ips", [])}

    def _is_suppressed(self, rule: dict, event: dict) -> bool:
        if rule["id"] in self._suppressed_rule_ids:
            return True
        details = event.get("details", {})
        process_values = (details.get("name"), details.get("exe"), details.get("process_name"))
        if any(str(value).lower() in self._trusted_processes for value in process_values if value):
            return True
        ip_values = (details.get("src_ip"), details.get("dst_ip"), details.get("remote_ip"), details.get("local_ip"))
        return any(str(value) in self._trusted_ips for value in ip_values if value)

    def _build_alert(self, rule: dict, event: dict, group_key: Optional[str] = None) -> dict:
        details = event.get("details", {})
        evidence = {
            "event_id": event.get("id"),
            "event_timestamp": event.get("timestamp"),
            "source": event.get("source"),
            "event_type": event.get("event_type"),
            "details": details,
        }
        recommendation = rule.get(
            "recommendation",
            "Review the triggering evidence, verify whether the activity is authorized, and investigate related events before taking remediation.",
        )
        return {
            "id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "rule_id": rule["id"],
            "title": rule["title"],
            "description": rule["description"],
            "mitre_technique": rule.get("mitre_technique"),
            "severity": rule["severity"],
            "source_event_id": event.get("id"),
            "group_key": group_key,
            "category": rule.get("category", "detection"),
            "confidence": float(rule.get("confidence", 0.8)),
            "details": {"triggering_event_type": event.get("event_type"), "triggering_source": event.get("source")},
            "evidence": evidence,
            "recommendation": recommendation,
            "affected_user": details.get("username") or details.get("user") or details.get("account"),
            "affected_process": details.get("name") or details.get("exe") or details.get("process_name"),
            "affected_ip": details.get("src_ip") or details.get("remote_ip") or details.get("dst_ip"),
        }

    def evaluate(self, event: dict) -> List[dict]:
        """Run one event through every loaded rule. Returns 0+ alerts."""
        alerts = []
        for rule in self._rules:
            if rule["id"] in self._suppressed_rule_ids or self._is_suppressed(rule, event):
                continue
            if not rule_matches_event(event, rule):
                continue

            rule_type = rule.get("type", "simple")
            if rule_type == "simple":
                alerts.append(self._build_alert(rule, event))

            elif rule_type in ("threshold", "threshold_unique"):
                group_key = str(get_field(event, rule["group_by"])) if rule.get("group_by") else "global"
                unique_value = get_field(event, rule["unique_field"]) if rule_type == "threshold_unique" else None
                try:
                    ts = _parse_ts(event["timestamp"])
                except (ValueError, KeyError):
                    continue
                threshold = rule.get("threshold_count", 5)
                window = rule.get("window_seconds", 60)
                fired = self._tracker.record_and_check(
                    rule["id"], group_key, ts, window, threshold, unique_value
                )
                if fired:
                    alerts.append(self._build_alert(rule, event, group_key=group_key))
        return alerts

    @property
    def rule_count(self) -> int:
        return len(self._rules)
