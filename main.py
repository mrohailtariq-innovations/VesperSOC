"""
main.py

Entrypoint. Wires the whole pipeline together:

  4 collector threads -> EventBus -> [this process's consumer loop, its own
  thread] -> EventStore (persistence) + RuleEngine (+ AlertManager) ->
  meanwhile the AnomalyEngine runs on its own timer thread, publishing its
  own findings back onto the bus -> the TUI (main thread) polls EventStore.

Run with:  python main.py
Stop with: press 'q' in the dashboard, or Ctrl+C in the terminal.
"""

import os
import sys
import threading
import time

import yaml

from core.logger import configure_logging, get_logger
from core.event_bus import EventBus
from core.event_store import EventStore
from collectors.event_log_collector import EventLogCollector
from collectors.network_collector import NetworkCollector
from collectors.process_registry_collector import ProcessRegistryCollector
from collectors.file_integrity_collector import FileIntegrityCollector
from detection.rule_engine import RuleEngine
from detection.anomaly_engine import AnomalyEngine
from alerting.alert_manager import AlertManager
from ui.dashboard import SocDashboard

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config", "config.yaml")


def load_config() -> dict:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def build_notifier(config: dict):
    if not config["alerting"]["desktop_notifications"]:
        return None
    from alerting.notifier import notify_desktop
    return notify_desktop


def _run_with_crash_logging(name: str, target, *args):
    """Wraps every thread's actual target function. Without this, an
    exception that escapes a collector's own internal try/except blocks
    kills that thread completely silently - Python's default behavior is
    to print it to stderr, but stderr is exactly what we deliberately
    stopped routing to the console so it wouldn't corrupt the TUI (see
    core/logger.py). That trade-off means an unwrapped crash would
    previously vanish with literally no record anywhere. This guarantees
    it's always captured in data/soc_tool.log, and the dashboard also
    checks thread.is_alive() every refresh to surface it live in the UI."""
    logger = get_logger(f"main.{name}")
    try:
        target(*args)
        logger.info("Thread '%s' exited normally", name)
    except Exception:
        logger.exception("Thread '%s' CRASHED - this collector is now dead until the tool is restarted", name)


def consumer_loop(bus: EventBus, store: EventStore, rule_engine: RuleEngine,
                   alert_manager: AlertManager, stop_event: threading.Event):
    """The one thread that drains the event bus: persists every event, then
    routes it either straight to the alert manager (anomaly-engine findings,
    which don't go through YAML rule matching) or through the rule engine.

    CRITICAL: this is the single most important thread in the whole tool -
    if it dies, NOTHING gets processed ever again, silently, even though
    every collector keeps running fine. The per-event body is wrapped in
    its own try/except so one malformed or unexpected event gets logged
    and skipped instead of taking down the entire pipeline permanently."""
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

            if event["source"] == "anomaly_engine":
                details = event["details"]
                alert = {
                    "id": event["id"],
                    "timestamp": event["timestamp"],
                    "rule_id": "statistical_anomaly",
                    "title": "Unusual activity pattern detected",
                    "description": (
                        f"The anomaly engine flagged this time window as statistically unusual "
                        f"({' + '.join(details.get('reasons', ['multivariate pattern']))}). "
                        f"Window counts: {details.get('window_features')}"
                    ),
                    "mitre_technique": None,
                    "severity": event["severity_hint"],
                    "source_event_id": event["id"],
                    "group_key": None,
                    "details": details,
                }
                alert_manager.process(alert)
            else:
                for alert in rule_engine.evaluate(event):
                    alert_manager.process(alert)
        except Exception:
            errors += 1
            logger.exception("Consumer failed to process one event (skipping it, continuing) - event was: %r", event)

        if processed % 500 == 0 and processed > 0:
            logger.info("Processed %d events so far (bus depth: %d, dropped: %d, errors: %d)",
                        processed, bus.qsize(), bus.dropped_count, errors)

    logger.info("Consumer loop stopped (%d events processed, %d errors)", processed, errors)


def main():
    config = load_config()
    base_dir = os.path.dirname(__file__)
    log_file = os.path.join(base_dir, config["general"]["log_file"])
    db_path = os.path.join(base_dir, config["general"]["db_path"])

    configure_logging(log_file, config["general"]["log_level"], enable_console=False)
    logger = get_logger("main")
    logger.info("=" * 60)
    logger.info("SOC Tool starting up")
    logger.info("=" * 60)

    store = EventStore(db_path)
    bus = EventBus(max_size=config["general"]["event_bus_max_size"])

    rules_dir = os.path.join(base_dir, config["detection"]["rules_dir"])
    rule_engine = RuleEngine(rules_dir, config["detection"]["thresholds"])

    notifier_fn = build_notifier(config)
    alert_manager = AlertManager(
        store,
        cooldown_seconds=config["detection"]["alert_cooldown_seconds"],
        notify_min_severity=config["alerting"]["notify_min_severity"],
        notifier_fn=notifier_fn,
    )

    anomaly_engine = AnomalyEngine(
        store, bus,
        window_seconds=config["anomaly_engine"]["window_seconds"],
        min_baseline_windows=config["anomaly_engine"]["min_baseline_windows"],
        retrain_every_windows=config["anomaly_engine"]["retrain_every_windows"],
        contamination=config["anomaly_engine"]["contamination"],
    )

    stop_event = threading.Event()
    threads = {}  # name -> Thread, so the dashboard can check .is_alive() per collector

    cfg_c = config["collectors"]

    if cfg_c["event_log"]["enabled"]:
        collector = EventLogCollector(bus, cfg_c["event_log"]["logs"], cfg_c["event_log"]["poll_interval_seconds"])
        name = "EventLogCollector"
        threads[name] = threading.Thread(
            target=_run_with_crash_logging, args=(name, collector.run_blocking_until_stopped, stop_event),
            name=name, daemon=True,
        )

    if cfg_c["network"]["enabled"]:
        collector = NetworkCollector(bus, cfg_c["network"]["bpf_filter"], cfg_c["network"]["interface"])
        name = "NetworkCollector"
        threads[name] = threading.Thread(
            target=_run_with_crash_logging, args=(name, collector.run_blocking_until_stopped, stop_event),
            name=name, daemon=True,
        )

    if cfg_c["process_registry"]["enabled"]:
        collector = ProcessRegistryCollector(bus, cfg_c["process_registry"]["watch_registry_keys"],
                                              cfg_c["process_registry"]["poll_interval_seconds"])
        name = "ProcessRegistryCollector"
        threads[name] = threading.Thread(
            target=_run_with_crash_logging, args=(name, collector.run_blocking_until_stopped, stop_event),
            name=name, daemon=True,
        )

    if cfg_c["file_integrity"]["enabled"]:
        watched = [os.path.join(base_dir, p) for p in cfg_c["file_integrity"]["watched_paths"]]
        collector = FileIntegrityCollector(bus, watched, cfg_c["file_integrity"]["hash_algorithm"])
        name = "FileIntegrityCollector"
        threads[name] = threading.Thread(
            target=_run_with_crash_logging, args=(name, collector.run_blocking_until_stopped, stop_event),
            name=name, daemon=True,
        )

    if config["anomaly_engine"]["enabled"]:
        name = "AnomalyEngine"
        threads[name] = threading.Thread(
            target=_run_with_crash_logging, args=(name, anomaly_engine.run_blocking_until_stopped, stop_event),
            name=name, daemon=True,
        )

    name = "Consumer"
    threads[name] = threading.Thread(
        target=_run_with_crash_logging,
        args=(name, consumer_loop, bus, store, rule_engine, alert_manager, stop_event),
        name=name, daemon=True,
    )

    for name, t in threads.items():
        t.start()
        logger.info("Started thread: %s", name)

    app = SocDashboard(
        store,
        threads=threads,
        refresh_interval=config["ui"]["refresh_interval_seconds"],
        max_events=config["ui"]["max_events_shown"],
        max_alerts=config["ui"]["max_alerts_shown"],
    )

    try:
        app.run()
    except KeyboardInterrupt:
        pass
    finally:
        logger.info("Shutting down - signaling all threads to stop...")
        stop_event.set()
        for t in threads.values():
            t.join(timeout=5)
        store.close()
        logger.info("Shutdown complete")


if __name__ == "__main__":
    main()
