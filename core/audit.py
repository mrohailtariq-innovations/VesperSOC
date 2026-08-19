"""Read-only security audit checks.

Checks are deliberately defensive and use only local inspection. Windows-only
checks report `unavailable` with a reason when run elsewhere; they never turn
missing access into a fabricated pass or finding.
"""

from __future__ import annotations

import ctypes
import os
import platform
import socket
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.event_store import EventStore
from core.logger import get_logger

logger = get_logger(__name__)


def _finding(category: str, severity: str, title: str, description: str, evidence: dict, recommendation: str) -> dict:
    return {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "category": category,
        "severity": severity,
        "title": title,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def is_windows_admin() -> bool | None:
    if platform.system() != "Windows":
        return None
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _check_event_log_access() -> tuple[str, str]:
    if platform.system() != "Windows":
        return "unavailable", "Windows Event Log API is only available on Windows"
    try:
        import win32evtlog
        handles = []
        try:
            for channel in ("System", "Security"):
                handle = win32evtlog.OpenEventLog(None, channel)
                handles.append(handle)
            return "available", "System and Security channels opened successfully"
        finally:
            for handle in handles:
                win32evtlog.CloseEventLog(handle)
    except Exception as exc:
        return "unavailable", f"Windows Event Log access failed: {exc}"


def _check_firewall() -> tuple[str, str]:
    if platform.system() != "Windows":
        return "unavailable", "Windows Firewall inspection is only available on Windows"
    try:
        result = subprocess.run(
            ["netsh", "advfirewall", "show", "allprofiles", "state"],
            capture_output=True, text=True, timeout=8, check=False,
        )
        output = (result.stdout or result.stderr).strip()
        if result.returncode != 0:
            return "unavailable", output[:400] or f"netsh exited with {result.returncode}"
        if "OFF" in output.upper():
            return "finding", "At least one Windows Firewall profile reports OFF"
        return "available", "Windows Firewall profiles report enabled state"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "unavailable", f"Firewall inspection failed: {exc}"


def run_audit(store: EventStore, config: dict[str, Any]) -> dict[str, Any]:
    """Run read-only audit checks and persist every finding."""
    findings: list[dict] = []
    checks: list[dict] = []
    system = platform.system()
    checks.append({"name": "platform", "state": "available", "message": f"{system} {platform.release()}"})
    checks.append({"name": "hostname", "state": "available", "message": socket.gethostname()})

    admin = is_windows_admin()
    if admin is None:
        checks.append({"name": "administrator", "state": "unavailable", "message": "Administrator status is Windows-specific"})
    elif admin:
        checks.append({"name": "administrator", "state": "available", "message": "Process is elevated"})
    else:
        checks.append({"name": "administrator", "state": "finding", "message": "Process is not elevated; some telemetry will be unavailable"})
        findings.append(_finding(
            "permissions", "medium", "Administrative telemetry access is unavailable",
            "The current process is not elevated, so Security Event Log and packet capture access may be restricted.",
            {"administrator": False},
            "Run only the required audit/monitoring command from an elevated terminal if the user authorizes it.",
        ))

    event_state, event_message = _check_event_log_access()
    checks.append({"name": "windows_event_logs", "state": event_state, "message": event_message})
    if event_state == "unavailable" and system == "Windows":
        findings.append(_finding(
            "telemetry", "high", "Windows Event Log access is unavailable",
            "Security detections that depend on Windows Event Logs cannot be trusted until access is restored.",
            {"message": event_message},
            "Verify the channel exists, run with the least required permissions, and review the application log.",
        ))

    firewall_state, firewall_message = _check_firewall()
    checks.append({"name": "firewall", "state": firewall_state, "message": firewall_message})
    if firewall_state == "finding":
        findings.append(_finding(
            "network", "high", "Windows Firewall reports a disabled profile",
            "A disabled firewall profile increases exposure to unwanted inbound traffic.",
            {"message": firewall_message},
            "Review each firewall profile and enable it according to the host's security policy.",
        ))

    try:
        import psutil
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage(str(Path.home().anchor or "/"))
        checks.append({"name": "system_resources", "state": "available", "message": f"RAM {memory.percent:.1f}% used; disk {disk.percent:.1f}% used"})
        if memory.percent >= 90:
            findings.append(_finding("system", "medium", "High memory utilization", "Memory utilization is currently high.", {"memory_percent": memory.percent}, "Identify unnecessary processes and confirm the host is not under resource pressure."))
        if disk.percent >= 90:
            findings.append(_finding("system", "medium", "Low disk capacity", "The primary filesystem is nearly full, which can affect logging and retention.", {"disk_percent": disk.percent}, "Free disk space or reduce local retention after preserving required evidence."))
    except Exception as exc:
        checks.append({"name": "system_resources", "state": "unavailable", "message": str(exc)})

    for finding in findings:
        store.insert_audit_finding(finding)

    severity_counts = {severity: sum(1 for item in findings if item["severity"] == severity) for severity in ("critical", "high", "medium", "low", "info")}
    risk = "critical" if severity_counts["critical"] else "high" if severity_counts["high"] else "medium" if severity_counts["medium"] else "low" if severity_counts["low"] else "informational"
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "host": socket.gethostname(),
        "platform": f"{platform.system()} {platform.release()}",
        "risk_level": risk,
        "checks": checks,
        "findings": findings,
        "counts": severity_counts,
    }
