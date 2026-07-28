"""
collectors/event_log_collector.py

Real-time tailing of Windows Event Log channels (Security, System) via
pywin32's win32evtlog module.

Requires Administrator - AND, for the Security channel specifically, the
SeSecurityPrivilege privilege explicitly ENABLED in this process's token.
Being an elevated Administrator grants you that privilege but does not
turn it on by default; _enable_security_privilege() below does that with
AdjustTokenPrivileges. Skipping this step is exactly what produces
Windows error 1314, "A required privilege is not held by the client." -
a genuinely common, easy-to-miss gotcha in Windows security programming
that catches out most people the first time they read the Security log.

IMPORTANT pywin32 detail: the raw `EventID` field returned by ReadEventLog
is a 32-bit value where the actual Event ID shown in Event Viewer is only
the LOW 16 BITS - the high bits encode severity/facility/customer flags.
You must mask with `& 0xFFFF` or you'll compare against the wrong numbers
forever. This is handled once, centrally, in _normalize_raw_event().

As with the other collectors, the parsing/normalization logic is a pure
function (_normalize_raw_event) tested here with constructed mock objects
that mimic pywin32's event record shape - the actual OpenEventLog/
ReadEventLog calls only run on Windows and are exercised on your host.
"""

import threading
import time
from typing import Optional

from core.event_bus import EventBus, make_event
from core.logger import get_logger

logger = get_logger(__name__)

# A small, high-value subset of Windows Security/System Event IDs.
# These are standard, publicly documented Windows auditing event IDs used
# throughout the blue-team/SOC world (Microsoft's own docs, Sigma rules,
# every SIEM vendor's default rule pack) - this is defensive detection
# knowledge, the same way a locksmith knows which pins fail first.
EVENT_ID_MAP = {
    4624: ("logon_success", "info"),
    4625: ("logon_failed", "medium"),
    4720: ("user_account_created", "medium"),
    4732: ("user_added_to_admin_group", "high"),
    1102: ("audit_log_cleared", "critical"),   # classic anti-forensics / cover-tracks indicator
    7045: ("service_installed", "medium"),      # System log; common persistence technique
    4688: ("process_created_audited", "low"),   # only fires if process-creation auditing is enabled
}


def _enable_security_privilege():  # pragma: no cover (Windows-only)
    """Enables SeSecurityPrivilege in this process's token. Administrators
    hold this privilege but it sits disabled until a program turns it on
    with AdjustTokenPrivileges - being elevated alone is not enough to
    open the Security event log. If this raises, the process token
    genuinely doesn't hold the privilege at all, which usually means VS
    Code/PowerShell wasn't actually launched elevated (a user being an
    "Administrator account" is not the same as the process running
    elevated - see README troubleshooting)."""
    import win32api
    import win32con
    import win32security

    flags = win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), flags)
    luid = win32security.LookupPrivilegeValue(None, "SeSecurityPrivilege")
    win32security.AdjustTokenPrivileges(token, False, [(luid, win32security.SE_PRIVILEGE_ENABLED)])


def _normalize_raw_event(raw, channel: str) -> Optional[dict]:
    """Pure function: takes one raw pywin32 event record (or a mock with the
    same attributes: EventID, SourceName, TimeGenerated, StringInserts) and
    returns our normalized event dict, or None if it's not one we track."""
    real_id = raw.EventID & 0xFFFF  # mask off the severity/facility high bits - see module docstring
    mapping = EVENT_ID_MAP.get(real_id)
    if mapping is None:
        return None  # not in our watch-list - most events aren't interesting, and that's fine

    event_type, severity = mapping
    inserts = list(raw.StringInserts) if raw.StringInserts else []

    return make_event(
        "event_log",
        event_type,
        severity,
        {
            "channel": channel,
            "windows_event_id": real_id,
            "source_name": getattr(raw, "SourceName", ""),
            "time_generated": str(raw.TimeGenerated),
            "string_inserts": inserts,
        },
    )


class EventLogCollector:
    def __init__(self, bus: EventBus, channels: list, poll_interval: int = 5):
        self._bus = bus
        self._channels = channels
        self._poll_interval = poll_interval
        # tracks the highest RecordNumber already processed per channel, so
        # we never re-emit the same Windows event twice across poll cycles
        self._last_record_number = {ch: 0 for ch in channels}

    def _poll_channel(self, channel: str):  # pragma: no cover (Windows-only)
        import win32evtlog  # imported here so this module can be imported/tested on any OS

        handle = win32evtlog.OpenEventLog(None, channel)
        try:
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            events = win32evtlog.ReadEventLog(handle, flags, 0)
            newest_seen = self._last_record_number[channel]
            for raw in events:
                if raw.RecordNumber <= self._last_record_number[channel]:
                    break  # we've reached events already processed in a previous poll
                newest_seen = max(newest_seen, raw.RecordNumber)
                normalized = _normalize_raw_event(raw, channel)
                if normalized:
                    self._bus.publish(normalized)
            self._last_record_number[channel] = newest_seen
        finally:
            win32evtlog.CloseEventLog(handle)

    def run_blocking_until_stopped(self, stop_event: threading.Event):
        logger.info("Event Log collector started for channels: %s", self._channels)

        try:
            _enable_security_privilege()
            logger.info("SeSecurityPrivilege enabled for this process")
        except Exception as e:
            logger.error(
                "Could not enable SeSecurityPrivilege (%s). Reading the Security channel will "
                "likely fail with 'privilege not held' until this is resolved - confirm VS Code "
                "was actually launched via 'Run as administrator' (not just that your account is "
                "an admin account).", e
            )

        # First pass: establish a baseline so we don't flood the dashboard
        # with the machine's entire historical log on startup.
        for channel in self._channels:
            try:
                import win32evtlog
                handle = win32evtlog.OpenEventLog(None, channel)
                self._last_record_number[channel] = win32evtlog.GetNumberOfEventLogRecords(handle) + \
                    win32evtlog.GetOldestEventLogRecord(handle) - 1
                win32evtlog.CloseEventLog(handle)
            except Exception as e:
                logger.error(
                    "Could not open Event Log channel '%s' (%s). Run VS Code / PowerShell as "
                    "Administrator - reading the Security log requires elevation.", channel, e
                )

        while not stop_event.is_set():
            for channel in self._channels:
                try:
                    self._poll_channel(channel)
                except Exception:
                    logger.exception("Error polling Event Log channel '%s'", channel)
            stop_event.wait(self._poll_interval)
        logger.info("Event Log collector stopped")