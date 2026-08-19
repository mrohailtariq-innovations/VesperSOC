"""Explainable risk scoring based on actual alert findings.

The score is intentionally deterministic and local. It is not a probability of
compromise: it is an operational prioritization score derived from active
alerts, their severity, and confidence. False positives and resolved alerts do
not contribute.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

SEVERITY_WEIGHT = {"info": 0, "low": 4, "medium": 12, "high": 25, "critical": 40}
STATUS_EXCLUDED = {"resolved", "false_positive"}


@dataclass(frozen=True)
class RiskSnapshot:
    score: int
    level: str
    reason: str
    contributions: tuple[dict, ...]


def risk_level(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 25:
        return "medium"
    if score > 0:
        return "low"
    return "informational"


def calculate_risk(alerts: Iterable[dict]) -> RiskSnapshot:
    contributions = []
    score = 0
    for alert in alerts:
        if alert.get("status") in STATUS_EXCLUDED:
            continue
        severity = str(alert.get("severity", "info")).lower()
        base = SEVERITY_WEIGHT.get(severity, 0)
        if base == 0:
            continue
        confidence = alert.get("confidence", 1.0)
        try:
            confidence = max(0.0, min(1.0, float(confidence)))
        except (TypeError, ValueError):
            confidence = 1.0
        contribution = int(round(base * confidence))
        score += contribution
        contributions.append({
            "alert_id": alert.get("id"),
            "rule_id": alert.get("rule_id"),
            "severity": severity,
            "contribution": contribution,
        })

    score = min(score, 100)
    level = risk_level(score)
    if not contributions:
        reason = "No active alert findings are contributing to risk."
    else:
        top = sorted(contributions, key=lambda item: item["contribution"], reverse=True)[:3]
        evidence = ", ".join(f"{item['rule_id']} (+{item['contribution']})" for item in top)
        reason = f"Risk is {level.upper()} from active findings: {evidence}."
    return RiskSnapshot(score=score, level=level, reason=reason, contributions=tuple(contributions))
