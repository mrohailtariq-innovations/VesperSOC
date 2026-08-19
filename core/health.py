"""Runtime health and telemetry availability state.

Collectors are independent components. A failure in one collector must be
visible to the user without stopping the other collectors, and an unavailable
source must never be rendered as zero activity.
"""

from __future__ import annotations

import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass
class ComponentStatus:
    name: str
    state: str = "starting"  # starting, running, unavailable, degraded, failed, stopped
    message: str = ""
    updated_at: str = ""
    events_published: int = 0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class HealthRegistry:
    def __init__(self):
        self._lock = threading.RLock()
        self._items: dict[str, ComponentStatus] = {}

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def register(self, name: str, state: str = "starting", message: str = "") -> None:
        with self._lock:
            self._items[name] = ComponentStatus(name=name, state=state, message=message, updated_at=self._now())

    def update(self, name: str, state: str, message: str = "", events_published: int | None = None) -> None:
        with self._lock:
            item = self._items.setdefault(name, ComponentStatus(name=name))
            item.state = state
            item.message = message
            item.updated_at = self._now()
            if events_published is not None:
                item.events_published = events_published

    def increment_events(self, name: str, amount: int = 1) -> None:
        with self._lock:
            item = self._items.setdefault(name, ComponentStatus(name=name))
            item.events_published += amount
            item.updated_at = self._now()

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [item.as_dict() for item in self._items.values()]

    def get(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            item = self._items.get(name)
            return item.as_dict() if item else None

    def clear(self) -> None:
        with self._lock:
            self._items.clear()
