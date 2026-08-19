"""Validated configuration loading for Whisper Swap.

The loader keeps configuration local and deliberately does not read secrets from
YAML. OpenRouter credentials are read from the process environment only.
Relative paths are resolved against the repository/runtime base directory so
commands behave consistently regardless of the current working directory.
"""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any, Mapping

import yaml


DEFAULT_CONFIG: dict[str, Any] = {
    "project": {
        "name": "Whisper Swap",
        "developer_credit": "@developed by M.Rohail_Innovations",
        "linkedin_url": "",
        "github_url": "",
    },
    "general": {
        "db_path": "data/soc.db",
        "log_file": "data/soc_tool.log",
        "log_level": "INFO",
        "event_bus_max_size": 5000,
    },
    "collectors": {
        "event_log": {"enabled": True, "logs": ["Security", "System"], "poll_interval_seconds": 5},
        "network": {"enabled": True, "interface": None, "bpf_filter": "tcp"},
        "process_registry": {
            "enabled": True,
            "poll_interval_seconds": 8,
            "watch_registry_keys": [
                {"hive": "HKCU", "path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
                {"hive": "HKLM", "path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
                {"hive": "HKLM", "path": "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
            ],
        },
        "file_integrity": {
            "enabled": True,
            "poll_interval_seconds": 3,
            "watched_paths": ["data/fim_test_folder"],
            "hash_algorithm": "sha256",
        },
    },
    "detection": {
        "rules_dir": "detection/rules",
        "thresholds": {
            "failed_logon_count": 5,
            "failed_logon_window_seconds": 60,
            "port_scan_unique_ports": 10,
            "port_scan_window_seconds": 10,
        },
        "alert_cooldown_seconds": 120,
        "severity_threshold": "medium",
    },
    "anomaly_engine": {
        "enabled": True,
        "window_seconds": 30,
        "min_baseline_windows": 30,
        "retrain_every_windows": 20,
        "contamination": 0.05,
    },
    "alerting": {
        "desktop_notifications": True,
        "notify_min_severity": "high",
        "suppressed_rule_ids": [],
        "trusted_processes": [],
        "trusted_ips": [],
    },
    "storage": {"retention_days": 30, "vacuum_on_retention": True},
    "ai": {
        "enabled": False,
        "provider": "openrouter",
        "model": "",
        "requests_per_minute": 5,
        "requests_per_hour": 60,
        "daily_limit": 100,
        "max_tokens_per_request": 1000,
        "cooldown_seconds": 0,
        "send_raw_event_text": False,
    },
    "ui": {"refresh_interval_seconds": 2, "max_events_shown": 200, "max_alerts_shown": 100},
}

_ALLOWED_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
_ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def _merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, Mapping) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


def _positive_int(value: Any, field: str, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{field} must be an integer >= {minimum}")
    return value


def _validate(config: dict[str, Any]) -> None:
    general = config["general"]
    if general["log_level"] not in _ALLOWED_LEVELS:
        raise ValueError(f"general.log_level must be one of {sorted(_ALLOWED_LEVELS)}")
    _positive_int(general["event_bus_max_size"], "general.event_bus_max_size")

    for section_name in ("collectors", "detection", "anomaly_engine", "alerting", "storage", "ai", "ui"):
        if not isinstance(config.get(section_name), dict):
            raise ValueError(f"{section_name} must be a mapping")

    severity = config["detection"].get("severity_threshold", "medium")
    if severity not in _ALLOWED_SEVERITIES:
        raise ValueError(f"detection.severity_threshold must be one of {sorted(_ALLOWED_SEVERITIES)}")
    if config["alerting"]["notify_min_severity"] not in _ALLOWED_SEVERITIES:
        raise ValueError("alerting.notify_min_severity is invalid")

    for field in ("requests_per_minute", "requests_per_hour", "daily_limit", "max_tokens_per_request"):
        _positive_int(config["ai"][field], f"ai.{field}")
    if not 0 < float(config["anomaly_engine"]["contamination"]) < 0.5:
        raise ValueError("anomaly_engine.contamination must be between 0 and 0.5")
    _positive_int(config["storage"]["retention_days"], "storage.retention_days")

    for collector_name in ("event_log", "network", "process_registry", "file_integrity"):
        collector = config["collectors"][collector_name]
        if not isinstance(collector.get("enabled"), bool):
            raise ValueError(f"collectors.{collector_name}.enabled must be boolean")


def _resolve_path(base_dir: Path, value: str) -> str:
    path = Path(value).expanduser()
    return str(path if path.is_absolute() else base_dir / path)


def load_config(config_path: str | os.PathLike[str] | None = None, base_dir: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Load, merge, validate, and normalize configuration.

    A malformed file raises a concise ``ValueError`` so the CLI can show an
    actionable message rather than failing later with a missing-key traceback.
    """
    base = Path(base_dir or Path(__file__).resolve().parents[1]).resolve()
    path = Path(config_path or base / "config" / "config.yaml").expanduser()
    try:
        with path.open("r", encoding="utf-8") as handle:
            loaded = yaml.safe_load(handle) or {}
    except FileNotFoundError as exc:
        raise ValueError(f"Configuration file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ValueError(f"Configuration YAML is invalid: {exc}") from exc
    if not isinstance(loaded, Mapping):
        raise ValueError("Configuration root must be a mapping")

    config = _merge(DEFAULT_CONFIG, loaded)
    _validate(config)
    config["general"]["db_path"] = _resolve_path(base, config["general"]["db_path"])
    config["general"]["log_file"] = _resolve_path(base, config["general"]["log_file"])
    config["detection"]["rules_dir"] = _resolve_path(base, config["detection"]["rules_dir"])
    config["project"]["base_dir"] = str(base)
    return config


def ensure_runtime_dirs(config: Mapping[str, Any]) -> None:
    Path(config["general"]["db_path"]).parent.mkdir(parents=True, exist_ok=True)
    Path(config["general"]["log_file"]).parent.mkdir(parents=True, exist_ok=True)


def ai_api_key() -> str | None:
    """Return the OpenRouter key from the environment, never from a file."""
    return os.environ.get("OPENROUTER_API_KEY") or os.environ.get("OPENAI_API_KEY")


def public_config(config: Mapping[str, Any]) -> dict[str, Any]:
    """Return a JSON-safe view that contains no secret material."""
    result = copy.deepcopy(dict(config))
    result.pop("project", None)
    result.setdefault("ai", {})["api_key_configured"] = bool(ai_api_key())
    return result
