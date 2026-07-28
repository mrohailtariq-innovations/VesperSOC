"""
collectors/process_registry_collector.py

Two monitors sharing one thread's poll loop:

1. Process monitor - psutil.process_iter() snapshot every poll cycle,
   diffed against the previous snapshot to catch new/terminated processes.
   psutil is cross-platform, this part runs and is tested on Linux too.

2. Registry monitor - polls a small set of high-value "autorun" keys
   (Run/RunOnce), which is where most real Windows persistence malware
   plants itself (MITRE T1547.001). True real-time registry *event*
   subscription on Windows requires WMI eventing, which is comparatively
   fragile to get right in a 2-day build - polling + diffing every few
   seconds is the same detection outcome with far less moving parts, at
   the cost of a small (seconds-scale) detection delay.

Design choice for testability: the diffing algorithms (diff_process_snapshots,
diff_registry_snapshots) are pure functions with no OS dependency. The only
Windows-only code is _read_registry_snapshot(), which is isolated to one
small function using `winreg` (stdlib on Windows only).
"""

import platform
import threading
import time
from typing import Dict, List, Optional

import psutil

from core.event_bus import EventBus, make_event
from core.logger import get_logger

logger = get_logger(__name__)

IS_WINDOWS = platform.system() == "Windows"

if IS_WINDOWS:
    import winreg

    _HIVE_MAP = {
        "HKCU": winreg.HKEY_CURRENT_USER,
        "HKLM": winreg.HKEY_LOCAL_MACHINE,
    }


# ---------------------------------------------------------------------------
# Process monitoring - pure diff logic (testable on any OS)
# ---------------------------------------------------------------------------

def get_process_snapshot() -> Dict[int, dict]:
    """Real psutil snapshot: {pid: {name, exe, username, cmdline}}"""
    snapshot = {}
    for proc in psutil.process_iter(["pid", "name", "exe", "username", "cmdline"]):
        try:
            info = proc.info
            snapshot[info["pid"]] = {
                "name": info.get("name") or "",
                "exe": info.get("exe") or "",
                "username": info.get("username") or "",
                "cmdline": " ".join(info.get("cmdline") or []),
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            # Processes can exit mid-iteration, or be unreadable without admin - expected, not an error.
            continue
    return snapshot


def diff_process_snapshots(old: Dict[int, dict], new: Dict[int, dict]) -> List[dict]:
    """Pure function: returns a list of {'change': 'started'|'stopped', 'pid':, **info}"""
    changes = []
    for pid, info in new.items():
        if pid not in old:
            changes.append({"change": "started", "pid": pid, **info})
    for pid, info in old.items():
        if pid not in new:
            changes.append({"change": "stopped", "pid": pid, **info})
    return changes


# ---------------------------------------------------------------------------
# Registry monitoring - pure diff logic + isolated Windows-only reader
# ---------------------------------------------------------------------------

def diff_registry_snapshots(old: Dict[str, str], new: Dict[str, str]) -> List[dict]:
    """Pure function: compares two {value_name: value_data} dicts for one
    registry key and returns added/removed/changed entries."""
    changes = []
    for name, value in new.items():
        if name not in old:
            changes.append({"change": "added", "name": name, "value": value})
        elif old[name] != value:
            changes.append({"change": "modified", "name": name, "old_value": old[name], "new_value": value})
    for name, value in old.items():
        if name not in new:
            changes.append({"change": "removed", "name": name, "value": value})
    return changes


def _read_registry_snapshot(hive: str, path: str) -> Dict[str, str]:  # pragma: no cover (Windows-only)
    """Windows-only. Reads all values under one registry key into a dict."""
    if not IS_WINDOWS:
        raise RuntimeError("Registry access is only available on Windows")
    snapshot = {}
    try:
        with winreg.OpenKey(_HIVE_MAP[hive], path) as key:
            _num_values = winreg.QueryInfoKey(key)[1]
            for i in range(_num_values):
                name, value, _value_type = winreg.EnumValue(key, i)
                snapshot[name] = str(value)
    except FileNotFoundError:
        # Key doesn't exist (e.g. RunOnce is often empty/absent) - not an error, just empty.
        pass
    return snapshot


class ProcessRegistryCollector:
    def __init__(self, bus: EventBus, registry_keys: List[dict], poll_interval: int = 8):
        self._bus = bus
        self._registry_keys = registry_keys
        self._poll_interval = poll_interval
        self._proc_snapshot: Dict[int, dict] = {}
        self._registry_snapshots: Dict[str, Dict[str, str]] = {}

    def _poll_processes(self):
        new_snapshot = get_process_snapshot()
        if self._proc_snapshot:  # skip emitting on the very first poll (that's just "everything running now")
            for change in diff_process_snapshots(self._proc_snapshot, new_snapshot):
                if change["change"] == "started":
                    self._bus.publish(make_event(
                        "process", "process_started", "low",
                        {"pid": change["pid"], "name": change["name"], "exe": change["exe"],
                         "username": change["username"], "cmdline": change["cmdline"]},
                    ))
        self._proc_snapshot = new_snapshot

    def _poll_registry(self):
        if not IS_WINDOWS:
            return
        for key_cfg in self._registry_keys:
            hive, path = key_cfg["hive"], key_cfg["path"]
            key_id = f"{hive}\\{path}"
            new_snapshot = _read_registry_snapshot(hive, path)
            old_snapshot = self._registry_snapshots.get(key_id)
            if old_snapshot is not None:
                for change in diff_registry_snapshots(old_snapshot, new_snapshot):
                    severity = "high" if change["change"] == "added" else "medium"
                    self._bus.publish(make_event(
                        "registry", f"registry_value_{change['change']}", severity,
                        {"key": key_id, **{k: v for k, v in change.items() if k != "change"}},
                    ))
                    logger.warning("Registry autorun %s: %s\\%s -> %s", change["change"], key_id, change.get("name"), change)
            self._registry_snapshots[key_id] = new_snapshot

    def run_blocking_until_stopped(self, stop_event: threading.Event):
        logger.info("Process/Registry collector started (poll every %ds, windows_registry=%s)",
                     self._poll_interval, IS_WINDOWS)
        while not stop_event.is_set():
            try:
                self._poll_processes()
                self._poll_registry()
            except Exception:
                logger.exception("Error in process/registry poll cycle")
            stop_event.wait(self._poll_interval)
        logger.info("Process/Registry collector stopped")
