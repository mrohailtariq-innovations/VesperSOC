"""
alerting/notifier.py

Thin wrapper around plyer's cross-platform notification API. Wrapped in
try/except at the call site (see alert_manager.py) so a notification
backend failure (which does happen on some Windows configurations) never
takes down the rest of the tool - a missed toast popup is far less costly
than a crashed SOC tool.
"""

from core.logger import get_logger

logger = get_logger(__name__)


def notify_desktop(alert: dict) -> None:
    from plyer import notification  # imported lazily so this module can be imported without plyer installed, for tests

    title = f"[{alert['severity'].upper()}] {alert['title']}"
    message = alert.get("description", "")[:250]  # Windows toast messages have a practical length limit
    notification.notify(
        title=title,
        message=message,
        app_name="SOC Tool",
        timeout=8,
    )
