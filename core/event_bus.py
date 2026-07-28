"""
core/event_bus.py

A thread-safe, bounded queue that sits between the collectors (producers,
one thread each) and the detection engine (consumer, one thread).

Why bounded? On an 8GB host, an unbounded queue during a traffic burst
(e.g. a real port scan hitting the network collector) could grow without
limit and exhaust memory. We cap it and drop the oldest events instead -
this is the same "backpressure" trade-off real log shippers make.

Every event pushed onto the bus must already be a "normalized event" dict:
{
    "id": str,               # uuid4
    "timestamp": str,        # ISO 8601 UTC
    "source": str,            # "event_log" | "network" | "process" | "registry" | "file_integrity"
    "event_type": str,        # collector-specific subtype
    "severity_hint": str,     # "info" | "low" | "medium" | "high" | "critical"
    "details": dict           # source-specific fields
}
"""

import queue
import threading
from typing import Optional

from core.logger import get_logger

logger = get_logger(__name__)


def make_event(source: str, event_type: str, severity_hint: str, details: dict) -> dict:
    """Helper every collector uses to build a correctly-shaped event."""
    import uuid
    from datetime import datetime, timezone

    return {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "event_type": event_type,
        "severity_hint": severity_hint,
        "details": details,
    }


class EventBus:
    def __init__(self, max_size: int = 5000):
        self._q: "queue.Queue[dict]" = queue.Queue(maxsize=max_size)
        self._dropped_count = 0
        self._lock = threading.Lock()

    def publish(self, event: dict) -> None:
        """Non-blocking publish. If the bus is full, drop the oldest event
        to make room rather than blocking a collector thread indefinitely."""
        try:
            self._q.put_nowait(event)
        except queue.Full:
            try:
                self._q.get_nowait()  # drop oldest
                self._q.put_nowait(event)
                with self._lock:
                    self._dropped_count += 1
                if self._dropped_count % 100 == 1:
                    logger.warning(
                        "Event bus full - dropping oldest events (total dropped: %d). "
                        "Consider raising event_bus_max_size or narrowing collector filters.",
                        self._dropped_count,
                    )
            except queue.Empty:
                pass

    def consume(self, timeout: float = 1.0) -> Optional[dict]:
        """Blocks up to `timeout` seconds waiting for the next event.
        Returns None on timeout so the consumer loop can check its stop flag."""
        try:
            return self._q.get(timeout=timeout)
        except queue.Empty:
            return None

    def qsize(self) -> int:
        return self._q.qsize()

    @property
    def dropped_count(self) -> int:
        with self._lock:
            return self._dropped_count
