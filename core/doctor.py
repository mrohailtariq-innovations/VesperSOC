"""System diagnostics for `whisperswap doctor`."""

from __future__ import annotations

import importlib.util
import os
import platform
from pathlib import Path
from typing import Any

from core.audit import is_windows_admin
from core.config import ai_api_key


def _check(name: str, state: str, message: str) -> dict[str, str]:
    return {"name": name, "state": state, "message": message}


def run_doctor(config: dict[str, Any]) -> list[dict[str, str]]:
    results = []
    results.append(_check("Python runtime", "ok" if platform.python_version_tuple() >= ("3", "10", "0") else "warn", platform.python_version()))
    results.append(_check("Operating system", "ok" if platform.system() == "Windows" else "warn", f"{platform.system()} {platform.release()} (Windows-only collectors are unavailable here)"))
    for module, label in (("yaml", "PyYAML"), ("psutil", "Process telemetry"), ("watchdog", "File integrity"), ("textual", "Textual dashboard"), ("sklearn", "Anomaly engine")):
        state = "ok" if importlib.util.find_spec(module) else "warn"
        results.append(_check(label, state, "installed" if state == "ok" else f"Python module '{module}' is not installed"))
    admin = is_windows_admin()
    if admin is None:
        results.append(_check("Administrator privileges", "unavailable", "Windows-specific check; not applicable on this host"))
    else:
        results.append(_check("Administrator privileges", "ok" if admin else "warn", "elevated" if admin else "not elevated; some sources may be unavailable"))
    db_path = Path(config["general"]["db_path"])
    log_path = Path(config["general"]["log_file"])
    for path, label in ((db_path, "Local storage"), (log_path, "Log path")):
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            results.append(_check(label, "ok", str(path)))
        except OSError as exc:
            results.append(_check(label, "failed", str(exc)))
    rules_dir = Path(config["detection"]["rules_dir"])
    results.append(_check("Detection rules", "ok" if rules_dir.is_dir() else "failed", str(rules_dir)))
    ai_enabled = bool(config.get("ai", {}).get("enabled"))
    if ai_enabled and ai_api_key():
        results.append(_check("OpenRouter configuration", "ok", "AI is enabled and an environment key is configured (key not displayed)"))
    elif ai_enabled:
        results.append(_check("OpenRouter configuration", "warn", "AI is enabled but OPENROUTER_API_KEY is not configured; local monitoring remains available"))
    else:
        results.append(_check("OpenRouter configuration", "info", "AI analysis is disabled by default"))
    return results
