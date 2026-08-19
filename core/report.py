"""Report generation from the shared EventStore; no synthetic values are added."""

from __future__ import annotations

import csv
import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.event_store import EventStore
from core.risk import calculate_risk


def build_report(store: EventStore, limit: int = 500) -> dict[str, Any]:
    alerts = store.get_recent_alerts(limit=limit)
    events = store.get_recent_events(limit=limit)
    findings = store.get_audit_findings(limit=limit)
    risk = calculate_risk(alerts)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "risk": {"score": risk.score, "level": risk.level, "reason": risk.reason},
        "event_count": len(events),
        "alert_count": len(alerts),
        "audit_finding_count": len(findings),
        "events": events,
        "alerts": alerts,
        "audit_findings": findings,
    }


def write_report(store: EventStore, output: str | Path, fmt: str | None = None, limit: int = 500) -> Path:
    path = Path(output)
    fmt = (fmt or path.suffix.lstrip(".") or "json").lower()
    report = build_report(store, limit=limit)
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    elif fmt == "csv":
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["record_type", "timestamp", "severity", "id", "title_or_type", "description", "status"])
            for item in report["events"]:
                writer.writerow(["event", item.get("timestamp"), item.get("severity_hint"), item.get("id"), item.get("event_type"), json.dumps(item.get("details", {}), default=str), ""])
            for item in report["alerts"]:
                writer.writerow(["alert", item.get("timestamp"), item.get("severity"), item.get("id"), item.get("title"), item.get("description"), item.get("status", "new")])
            for item in report["audit_findings"]:
                writer.writerow(["audit_finding", item.get("timestamp"), item.get("severity"), item.get("id"), item.get("title"), item.get("description"), item.get("status", "open")])
    elif fmt in {"html", "htm"}:
        rows = []
        for item in report["alerts"]:
            rows.append(f"<tr><td>Alert</td><td>{html.escape(str(item.get('timestamp', '')))}</td><td>{html.escape(str(item.get('severity', '')))}</td><td>{html.escape(str(item.get('title', '')))}</td><td>{html.escape(str(item.get('description', '')))}</td></tr>")
        for item in report["audit_findings"]:
            rows.append(f"<tr><td>Audit finding</td><td>{html.escape(str(item.get('timestamp', '')))}</td><td>{html.escape(str(item.get('severity', '')))}</td><td>{html.escape(str(item.get('title', '')))}</td><td>{html.escape(str(item.get('description', '')))}</td></tr>")
        risk = report["risk"]
        content = "\n".join(rows) or "<tr><td colspan='5'>No stored alerts or audit findings.</td></tr>"
        path.write_text(
            "<!doctype html><meta charset='utf-8'><title>Whisper Swap Report</title>"
            "<style>body{font-family:system-ui;margin:2rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:.5rem;text-align:left}th{background:#18212b;color:white}</style>"
            f"<h1>Whisper Swap Security Report</h1><p>Generated: {html.escape(report['generated_at'])}</p>"
            f"<p><strong>Risk:</strong> {html.escape(str(risk['level']).upper())} ({risk['score']}/100). {html.escape(risk['reason'])}</p>"
            f"<table><thead><tr><th>Type</th><th>Timestamp</th><th>Severity</th><th>Title</th><th>Description</th></tr></thead><tbody>{content}</tbody></table>",
            encoding="utf-8",
        )
    elif fmt == "txt":
        risk = report["risk"]
        lines = ["WHISPER SWAP SECURITY REPORT", f"Generated: {report['generated_at']}", f"Risk: {risk['level'].upper()} ({risk['score']}/100)", risk["reason"], ""]
        for item in report["alerts"]:
            lines += [f"[{item.get('severity', '').upper()}] {item.get('title')}", str(item.get("description", "")), f"Status: {item.get('status', 'new')}", ""]
        path.write_text("\n".join(lines), encoding="utf-8")
    else:
        raise ValueError("Report format must be json, csv, html, or txt")
    return path
