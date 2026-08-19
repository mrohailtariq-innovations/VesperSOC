"""Whisper Swap command-line entry point.

The default command opens the live Textual dashboard. Subcommands expose the
same local EventStore for audit, status, investigation, diagnostics, and
reporting; there is no second or simulated data pipeline.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import threading
from pathlib import Path
from typing import Any, Iterable

from alerting.alert_manager import AlertManager
from collectors.event_log_collector import EventLogCollector
from collectors.file_integrity_collector import FileIntegrityCollector
from collectors.network_collector import NetworkCollector
from collectors.process_registry_collector import ProcessRegistryCollector
from core.audit import run_audit
from core.config import ensure_runtime_dirs, load_config as _load_config
from core.doctor import run_doctor
from core.event_bus import EventBus
from core.event_store import EventStore
from core.health import HealthRegistry
from core.logger import configure_logging, get_logger
from core.report import write_report
from core.risk import calculate_risk
from detection.anomaly_engine import AnomalyEngine
from detection.rule_engine import RuleEngine
from ui.dashboard import SocDashboard

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = str(BASE_DIR / "config" / "config.yaml")


def load_config() -> dict[str, Any]:
    """Compatibility wrapper retained for callers of the original entry point."""
    return _load_config(CONFIG_PATH, BASE_DIR)


def build_notifier(config: dict[str, Any]):
    if not config["alerting"]["desktop_notifications"]:
        return None
    from alerting.notifier import notify_desktop
    return notify_desktop


def _run_with_crash_logging(name: str, target, *args):
    logger = get_logger(f"main.{name}")
    try:
        target(*args)
        logger.info("Thread '%s' exited normally", name)
    except Exception:
        logger.exception("Thread '%s' CRASHED - this component is now unavailable until restart", name)


def _run_component(name: str, target, health: HealthRegistry, *args):
    """Run a component while publishing an explicit health state."""
    logger = get_logger(f"main.{name}")
    existing = health.get(name)
    start_state = "degraded" if existing and existing["state"] in {"unavailable", "degraded"} else "running"
    health.update(name, start_state, existing["message"] if existing else "Component started")
    try:
        target(*args)
        health.update(name, "stopped", "Component exited normally")
    except Exception as exc:
        health.update(name, "failed", f"{type(exc).__name__}: {exc}")
        logger.exception("Component '%s' crashed", name)


def consumer_loop(bus: EventBus, store: EventStore, rule_engine: RuleEngine,
                  alert_manager: AlertManager, stop_event: threading.Event):
    """Persist and evaluate every normalized event; isolate malformed events."""
    logger = get_logger("main.consumer")
    logger.info("Consumer loop started")
    processed = 0
    errors = 0
    while not stop_event.is_set():
        event = bus.consume(timeout=1.0)
        if event is None:
            continue
        try:
            store.insert_event(event)
            processed += 1
            if event.get("source") == "anomaly_engine":
                details = event.get("details", {})
                alert_manager.process({
                    "id": event["id"],
                    "timestamp": event["timestamp"],
                    "rule_id": "statistical_anomaly",
                    "title": "Unusual activity pattern detected",
                    "description": "The anomaly engine identified a statistically unusual real telemetry window.",
                    "mitre_technique": None,
                    "severity": event.get("severity_hint", "medium"),
                    "source_event_id": event["id"],
                    "group_key": None,
                    "category": "anomaly",
                    "confidence": float(details.get("confidence", 0.65)),
                    "details": details,
                    "evidence": {"event": event},
                    "recommendation": "Review the contributing event counts and investigate related process, authentication, and network activity.",
                })
            else:
                for alert in rule_engine.evaluate(event):
                    alert_manager.process(alert)
        except Exception:
            errors += 1
            logger.exception("Consumer failed to process one event; continuing. Event=%r", event)
        if processed and processed % 500 == 0:
            logger.info("Processed %d events (bus depth=%d dropped=%d errors=%d)", processed, bus.qsize(), bus.dropped_count, errors)
    logger.info("Consumer loop stopped (%d events processed, %d errors)", processed, errors)


def _build_threads(config: dict[str, Any], store: EventStore, bus: EventBus, stop_event: threading.Event, health: HealthRegistry) -> dict[str, threading.Thread]:
    rules_dir = config["detection"]["rules_dir"]
    rule_engine = RuleEngine(rules_dir, config["detection"]["thresholds"], config["alerting"])

    def update_risk(_alert: dict) -> None:
        snapshot = calculate_risk(store.get_recent_alerts(limit=10000))
        store.record_risk(snapshot.score, snapshot.level, snapshot.reason)

    alert_manager = AlertManager(
        store,
        cooldown_seconds=config["detection"]["alert_cooldown_seconds"],
        notify_min_severity=config["alerting"]["notify_min_severity"],
        notifier_fn=build_notifier(config),
        risk_callback=update_risk,
    )
    cfg_c = config["collectors"]
    threads: dict[str, threading.Thread] = {}

    def add(name: str, target, *args) -> None:
        if health.get(name) is None:
            health.register(name)
        threads[name] = threading.Thread(target=_run_component, args=(name, target, health, *args), name=name, daemon=True)

    if cfg_c["event_log"]["enabled"]:
        if platform.system() != "Windows":
            health.register("EventLogCollector", "unavailable", "Windows Event Log API is unavailable on this operating system")
        else:
            add("EventLogCollector", EventLogCollector(bus, cfg_c["event_log"]["logs"], cfg_c["event_log"].get("poll_interval_seconds", 5)).run_blocking_until_stopped, stop_event)
    if cfg_c["network"]["enabled"]:
        add("NetworkCollector", NetworkCollector(bus, cfg_c["network"].get("bpf_filter", "tcp"), cfg_c["network"].get("interface")).run_blocking_until_stopped, stop_event)
    if cfg_c["process_registry"]["enabled"]:
        if platform.system() != "Windows":
            health.register("ProcessRegistryCollector", "degraded", "Process telemetry is available; Windows registry persistence telemetry is unavailable")
        add("ProcessRegistryCollector", ProcessRegistryCollector(bus, cfg_c["process_registry"].get("watch_registry_keys", []), cfg_c["process_registry"].get("poll_interval_seconds", 8)).run_blocking_until_stopped, stop_event)
    if cfg_c["file_integrity"]["enabled"]:
        watched = [str(BASE_DIR / path) if not os.path.isabs(path) else path for path in cfg_c["file_integrity"].get("watched_paths", [])]
        add("FileIntegrityCollector", FileIntegrityCollector(bus, watched, cfg_c["file_integrity"].get("hash_algorithm", "sha256")).run_blocking_until_stopped, stop_event)

    if config["anomaly_engine"]["enabled"]:
        anomaly = AnomalyEngine(
            store, bus,
            window_seconds=config["anomaly_engine"]["window_seconds"],
            min_baseline_windows=config["anomaly_engine"]["min_baseline_windows"],
            retrain_every_windows=config["anomaly_engine"]["retrain_every_windows"],
            contamination=config["anomaly_engine"]["contamination"],
        )
        add("AnomalyEngine", anomaly.run_blocking_until_stopped, stop_event)
    add("Consumer", consumer_loop, bus, store, rule_engine, alert_manager, stop_event)
    return threads


def run_monitor(config: dict[str, Any], dashboard: bool = True) -> int:
    ensure_runtime_dirs(config)
    configure_logging(config["general"]["log_file"], config["general"]["log_level"], enable_console=not dashboard)
    logger = get_logger("main")
    store = EventStore(config["general"]["db_path"])
    bus = EventBus(max_size=config["general"]["event_bus_max_size"])
    stop_event = threading.Event()
    health = HealthRegistry()
    threads = _build_threads(config, store, bus, stop_event, health)
    for name, thread in threads.items():
        thread.start()
        logger.info("Started component: %s", name)
    try:
        if dashboard:
            SocDashboard(store, threads=threads, refresh_interval=config["ui"]["refresh_interval_seconds"], max_events=config["ui"]["max_events_shown"], max_alerts=config["ui"]["max_alerts_shown"], bus=bus, health=health).run()
        else:
            stop_event.wait()
    except KeyboardInterrupt:
        logger.info("Shutdown requested")
    finally:
        stop_event.set()
        for thread in threads.values():
            thread.join(timeout=5)
        store.close()
        logger.info("Shutdown complete")
    return 0


def _print_table(rows: Iterable[dict], columns: list[tuple[str, str]]) -> None:
    rows = list(rows)
    if not rows:
        print("No records available from the local data store.")
        return
    values = [[str(row.get(key, ""))[:120] for key, _label in columns] for row in rows]
    widths = [max(len(label), *(len(value[i]) for value in values)) for i, (_key, label) in enumerate(columns)]
    header = " | ".join(label.ljust(widths[i]) for i, (_key, label) in enumerate(columns))
    print(header)
    print("-+-".join("-" * width for width in widths))
    for value in values:
        print(" | ".join(item.ljust(widths[i]) for i, item in enumerate(value)))


def run_audit_command(config: dict[str, Any], confirmed: bool) -> int:
    if not confirmed:
        answer = input("Whisper Swap will perform a read-only audit of this authorized host. Continue? [y/N] ").strip().lower()
        if answer not in {"y", "yes"}:
            print("Audit cancelled; no changes were made.")
            return 0
    ensure_runtime_dirs(config)
    store = EventStore(config["general"]["db_path"])
    try:
        result = run_audit(store, config)
        print(f"AUDIT COMPLETE | Risk: {result['risk_level'].upper()}")
        _print_table(result["findings"], [("severity", "Severity"), ("category", "Category"), ("title", "Finding"), ("recommendation", "Recommendation")])
        print("\nTelemetry checks:")
        _print_table(result["checks"], [("name", "Component"), ("state", "State"), ("message", "Details")])
        return 0
    finally:
        store.close()


def run_status(config: dict[str, Any]) -> int:
    path = Path(config["general"]["db_path"])
    if not path.exists():
        print(f"Status: no local database yet ({path})")
        return 0
    store = EventStore(str(path))
    try:
        alerts = store.get_recent_alerts(limit=10000)
        risk = calculate_risk(alerts)
        print("WHISPER SWAP STATUS")
        print(f"Database: {path}")
        print(f"Risk: {risk.level.upper()} ({risk.score}/100)")
        print(f"Events: {store.count_events_since('0001-01-01T00:00:00+00:00')}")
        print(f"Alerts: {len(alerts)} | Active: {sum(a.get('status') not in {'resolved', 'false_positive'} for a in alerts)}")
        print(risk.reason)
        return 0
    finally:
        store.close()


def with_store(config: dict[str, Any], action) -> int:
    ensure_runtime_dirs(config)
    store = EventStore(config["general"]["db_path"])
    try:
        return action(store)
    finally:
        store.close()


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="whisperswap", description="Whisper Swap: real-telemetry Windows security monitoring and auditing")
    parser.add_argument("--config", default=CONFIG_PATH, help="Path to a YAML configuration file")
    sub = parser.add_subparsers(dest="command")
    for name in ("start", "monitor"):
        sub.add_parser(name, help="Start live monitoring and the TUI dashboard")
    sub.add_parser("status", help="Show local monitoring status and derived risk")
    audit = sub.add_parser("audit", help="Run a read-only security audit")
    audit.add_argument("--yes", action="store_true", help="Skip the confirmation prompt")
    for name, help_text in (("alerts", "List persisted alerts"), ("events", "List persisted telemetry events"), ("network", "List persisted network events"), ("processes", "List persisted process events")):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("--limit", type=int, default=50)
    alerts_parser = sub.choices["alerts"]
    alerts_parser.add_argument("--status", choices=("new", "acknowledged", "investigating", "resolved", "false_positive"))
    alerts_parser.add_argument("--set-status", nargs=2, metavar=("ALERT_ID", "STATUS"), choices=("new", "acknowledged", "investigating", "resolved", "false_positive"), help="Update one alert lifecycle status")
    report = sub.add_parser("report", help="Generate a report from the shared local store")
    report.add_argument("--output", default="data/whisperswap_report.json")
    report.add_argument("--format", choices=("json", "csv", "html", "txt"))
    report.add_argument("--limit", type=int, default=500)
    sub.add_parser("doctor", help="Diagnose runtime, dependency, and telemetry readiness")
    sub.add_parser("config", help="Show validated configuration without secrets")
    sub.add_parser("stop", help="Explain foreground-monitor shutdown behavior")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    try:
        config = _load_config(args.config, BASE_DIR)
    except ValueError as exc:
        parser.error(str(exc))
    command = args.command
    if command in (None, "start", "monitor"):
        return run_monitor(config, dashboard=True)
    if command == "audit":
        return run_audit_command(config, args.yes)
    if command == "status":
        return run_status(config)
    if command == "doctor":
        _print_table(run_doctor(config), [("state", "State"), ("name", "Check"), ("message", "Details")])
        return 0
    if command == "config":
        from core.config import public_config
        print(json.dumps(public_config(config), indent=2, ensure_ascii=False, default=str))
        return 0
    if command == "stop":
        print("Whisper Swap monitor runs in the foreground. Press Ctrl+C or the TUI quit key in the active monitor window.")
        return 0
    if command == "alerts":
        def list_alerts(store):
            if args.set_status:
                alert_id, status = args.set_status
                if not store.update_alert_status(alert_id, status):
                    print(f"Alert not found: {alert_id}")
                    return 1
                print(f"Updated {alert_id} to {status}")
            _print_table(store.get_recent_alerts(args.limit, status=args.status), [("timestamp", "Time"), ("severity", "Severity"), ("status", "Status"), ("title", "Alert"), ("rule_id", "Rule")])
            return 0
        return with_store(config, list_alerts)
    if command in {"events", "network", "processes"}:
        source = {"network": "network", "processes": "process"}.get(command)
        return with_store(config, lambda store: (_print_table(store.get_recent_events(args.limit, source=source), [("timestamp", "Time"), ("source", "Source"), ("event_type", "Type"), ("severity_hint", "Severity"), ("details", "Evidence")]) or 0))
    if command == "report":
        def make_report(store):
            output = write_report(store, args.output, args.format, args.limit)
            print(f"Report written to {output}")
            return 0
        return with_store(config, make_report)
    parser.error(f"Unsupported command: {command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
