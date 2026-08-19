"""
ui/dashboard.py

The live terminal dashboard for VesperSOC. Runs in the main thread; every
collector and detection module runs on its own background thread and
writes to the shared EventStore, so the dashboard just polls the store on
a timer and redraws - it never talks to collectors directly.

Layout:
  - Header (shows VesperSOC branding) / Footer (keybindings)
  - Left: recent events table (rolling)
  - Right: recent alerts table + a detail panel that shows the full
    description/MITRE mapping/group key of whichever alert row is
    currently highlighted - this is the "actionable" part: you can
    actually read the full context of an alert, not just a truncated title
  - Bottom: a stats bar (counts by severity, events processed, uptime)

Keybindings: 'q' quit, 'e' export the currently visible alerts to a CSV
file under data/ - a real, usable action for pulling something out of the
tool to attach to notes/a report.
"""

import csv
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Header, Footer, DataTable, Static

from core.event_store import EventStore
from core.logger import get_logger

logger = get_logger(__name__)

SEVERITY_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "bold yellow",
    "low": "green",
    "info": "dim white",
}


class SocDashboard(App):
    TITLE = "🛡 VesperSOC 🔍"
    SUB_TITLE = "Real-Time Security Operations Center"

    CSS = """
    #main { height: 1fr; }
    #events_panel { width: 1fr; border: solid $primary; }
    #alerts_panel { width: 1fr; border: solid $primary; }
    #alerts_table { height: 1fr; }
    #alert_detail { height: 8; border-top: solid $accent; padding: 0 1; }
    #health_bar { height: 3; border: solid $accent; content-align: center middle; }
    #stats_bar { height: 3; border: solid $accent; content-align: center middle; }
    .panel_title { text-style: bold; background: $primary; color: $text; padding: 0 1; }
    """
    BINDINGS = [
        ("q", "quit", "Quit"),
        ("e", "export_alerts", "Export alerts (CSV)"),
    ]

    def __init__(self, store: EventStore, threads: Optional[dict] = None, refresh_interval: float = 2.0,
                 max_events: int = 200, max_alerts: int = 100, bus=None, health=None):
        super().__init__()
        self._store = store
        self._threads = threads or {}  # name -> threading.Thread, for live health reporting
        self._bus = bus
        self._health = health
        self._refresh_interval = refresh_interval
        self._max_events = max_events
        self._max_alerts = max_alerts
        self._start_time = time.time()
        self._alerts_by_key: dict = {}  # row key -> full alert dict, for the detail panel

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="main"):
            with Vertical(id="events_panel"):
                yield Static("LIVE EVENTS", classes="panel_title")
                yield DataTable(id="events_table")
            with Vertical(id="alerts_panel"):
                yield Static("ALERTS  (↑/↓ to inspect, 'e' to export)", classes="panel_title")
                yield DataTable(id="alerts_table")
                yield Static("Select an alert above to see full details here.", id="alert_detail")
        yield Static("Checking collector health...", id="health_bar")
        yield Static("Starting...", id="stats_bar")
        yield Footer()

    def on_mount(self) -> None:
        events_table = self.query_one("#events_table", DataTable)
        events_table.add_columns("Time", "Source", "Type", "Severity")
        events_table.cursor_type = "row"

        alerts_table = self.query_one("#alerts_table", DataTable)
        alerts_table.add_columns("Time", "Severity", "Title", "MITRE")
        alerts_table.cursor_type = "row"

        self.refresh_data()
        self.set_interval(self._refresh_interval, self.refresh_data)
        alerts_table.focus()  # alerts are the actionable panel - start focused here, not on the raw event feed

    @staticmethod
    def _short_time(iso_ts: str) -> str:
        try:
            dt = datetime.fromisoformat(iso_ts)
            return dt.strftime("%H:%M:%S")
        except (ValueError, TypeError):
            return str(iso_ts)[:8]

    def _render_alert_detail(self, alert: dict) -> str:
        sev = alert["severity"]
        lines = [
            f"[{SEVERITY_STYLE.get(sev, '')}]{alert['title']}  [{sev.upper()}][/]",
            f"MITRE: {alert.get('mitre_technique') or '-'}   "
            f"Rule: {alert.get('rule_id', '-')}   "
            f"Group: {alert.get('group_key') or '-'}   "
            f"Status: {alert.get('status', 'new')}   Confidence: {float(alert.get('confidence', 0.0)):.0%}   "
            f"Time: {alert.get('timestamp', '-')}",
            "",
            alert.get("description", ""),
            "",
            f"Recommendation: {alert.get('recommendation') or 'Review evidence and investigate related activity.'}",
        ]
        return "\n".join(lines)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id != "alerts_table":
            return
        if event.row_key is None or event.row_key.value not in self._alerts_by_key:
            return
        alert = self._alerts_by_key[event.row_key.value]
        self.query_one("#alert_detail", Static).update(self._render_alert_detail(alert))

    def action_export_alerts(self) -> None:
        try:
            alerts = self._store.get_recent_alerts(limit=self._max_alerts)
            data_dir = Path("data")
            data_dir.mkdir(exist_ok=True)
            filename = data_dir / f"alerts_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            with open(filename, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["timestamp", "severity", "rule_id", "title", "mitre_technique", "group_key", "description"])
                for a in alerts:
                    writer.writerow([
                        a["timestamp"], a["severity"], a["rule_id"], a["title"],
                        a.get("mitre_technique") or "", a.get("group_key") or "", a.get("description", ""),
                    ])
            self.notify(f"Exported {len(alerts)} alerts to {filename}", title="Export complete")
            logger.info("Exported %d alerts to %s", len(alerts), filename)
        except Exception:
            logger.exception("Alert export failed")
            self.notify("Export failed - check data/soc_tool.log", severity="error", title="Export error")

    def _render_health_line(self) -> str:
        if self._health is not None:
            statuses = self._health.snapshot()
            unavailable = [item for item in statuses if item["state"] in {"unavailable", "failed"}]
            degraded = [item for item in statuses if item["state"] == "degraded"]
            if unavailable:
                detail = "; ".join(f"{item['name']}: {item['message']}" for item in unavailable)
                return f"[bold white on red] TELEMETRY UNAVAILABLE / FAILED: {detail} [/]"
            if degraded:
                detail = "; ".join(f"{item['name']}: {item['message']}" for item in degraded)
                return f"[bold yellow] DEGRADED: {detail} [/]"
        if not self._threads:
            return "No thread health info available (dashboard started without it)"
        dead = [name for name, t in self._threads.items() if not t.is_alive()]
        alive = [name for name in self._threads if name not in dead]
        if dead:
            return (
                f"[bold white on red] DOWN: {', '.join(dead)} - check data/soc_tool.log for the exact error [/]  |  "
                f"Still running: {', '.join(alive) if alive else 'none'}"
            )
        return f"[bold green] All {len(alive)} collector/detection threads running [/]  ({', '.join(alive)})"

    def refresh_data(self) -> None:
        try:
            self.query_one("#health_bar", Static).update(self._render_health_line())

            events = self._store.get_recent_events(limit=self._max_events)
            alerts = self._store.get_recent_alerts(limit=self._max_alerts)
            severity_counts = self._store.get_alert_counts_by_severity()
            total_events = self._store.count_events_since("2000-01-01T00:00:00")

            events_table = self.query_one("#events_table", DataTable)
            events_table.clear()
            for ev in events[:50]:  # only render the newest 50 rows - keeps the TUI responsive
                events_table.add_row(
                    self._short_time(ev["timestamp"]), ev["source"], ev["event_type"], ev["severity_hint"]
                )

            alerts_table = self.query_one("#alerts_table", DataTable)
            previously_selected = alerts_table.cursor_row
            alerts_table.clear()
            self._alerts_by_key = {}
            for alert in alerts[:50]:
                sev = alert["severity"]
                self._alerts_by_key[alert["id"]] = alert
                alerts_table.add_row(
                    self._short_time(alert["timestamp"]),
                    f"[{SEVERITY_STYLE.get(sev, '')}]{sev.upper()}[/]",
                    alert["title"],
                    alert.get("mitre_technique") or "-",
                    key=alert["id"],
                )
            # keep the cursor roughly where it was instead of snapping back to row 0 every refresh
            if alerts_table.row_count and previously_selected is not None:
                alerts_table.cursor_coordinate = (min(previously_selected, alerts_table.row_count - 1), 0)

            uptime_min = int((time.time() - self._start_time) / 60)
            active_alerts = [alert for alert in alerts if alert.get("status") not in {"resolved", "false_positive"}]
            risk_score = min(100, sum(int(alert.get("risk_contribution", 0)) for alert in active_alerts))
            if risk_score >= 80:
                risk_level = "CRITICAL"
            elif risk_score >= 55:
                risk_level = "HIGH"
            elif risk_score >= 25:
                risk_level = "MEDIUM"
            elif risk_score > 0:
                risk_level = "LOW"
            else:
                risk_level = "INFORMATIONAL"
            dropped = self._bus.dropped_count if self._bus is not None else 0
            stats_line = (
                f"Uptime: {uptime_min}m | Events captured: {total_events} | "
                f"Risk: {risk_level} ({risk_score}/100) | "
                f"Alerts critical:{severity_counts.get('critical', 0)} high:{severity_counts.get('high', 0)} "
                f"medium:{severity_counts.get('medium', 0)} low:{severity_counts.get('low', 0)} | "
                f"Bus dropped:{dropped} | 'e' export | 'q' quit"
            )
            self.query_one("#stats_bar", Static).update(stats_line)
        except Exception:
            logger.exception("Dashboard refresh failed (non-fatal, will retry next interval)")
