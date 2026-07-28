"""
collectors/file_integrity_collector.py

Real-time File Integrity Monitoring (FIM).

Two layers of detection, same as real FIM tools (Tripwire/OSSEC/Wazuh syscheck):
1. OS-level filesystem events (create/modify/delete/move) via watchdog -
   these fire immediately, no polling delay.
2. SHA-256 baseline hashing - on startup we hash every watched file once.
   When a modify event fires, we re-hash and compare against the baseline.
   A changed hash is a stronger signal than "the file was touched" (e.g.
   some editors update mtime without changing content) and is what
   actually powers the detection rule.

hash_snapshot() and diff-relevant helpers are written as pure functions so
they can be unit tested without touching a real filesystem watcher.
"""

import hashlib
import os
import threading
import time
from typing import Callable, Dict, Optional

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from core.event_bus import EventBus, make_event
from core.logger import get_logger

logger = get_logger(__name__)


def hash_file(path: str, algorithm: str = "sha256", chunk_size: int = 65536) -> Optional[str]:
    """Hash a single file in chunks (safe for large files, bounded memory).
    Returns None if the file can't be read (deleted mid-scan, permission denied, etc.)
    rather than raising - transient FS races are expected and not a bug."""
    try:
        h = hashlib.new(algorithm)
        with open(path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except (FileNotFoundError, PermissionError, OSError) as e:
        logger.debug("Could not hash %s: %s", path, e)
        return None


def build_baseline(watched_paths, algorithm: str = "sha256") -> Dict[str, str]:
    """Walk every watched path and hash every file found. Pure function,
    easy to unit test with a temp directory."""
    baseline = {}
    for root_path in watched_paths:
        if not os.path.exists(root_path):
            logger.warning("Watched path does not exist yet, skipping: %s", root_path)
            continue
        if os.path.isfile(root_path):
            digest = hash_file(root_path, algorithm)
            if digest:
                baseline[os.path.abspath(root_path)] = digest
            continue
        for dirpath, _dirnames, filenames in os.walk(root_path):
            for fname in filenames:
                full = os.path.join(dirpath, fname)
                digest = hash_file(full, algorithm)
                if digest:
                    baseline[os.path.abspath(full)] = digest
    return baseline


class _FIMHandler(FileSystemEventHandler):
    """Bridges watchdog's callback-per-event model onto our event bus,
    with hash-based verification for modify events."""

    def __init__(self, bus: EventBus, baseline: Dict[str, str], algorithm: str, lock: threading.Lock):
        self._bus = bus
        self._baseline = baseline
        self._algorithm = algorithm
        self._lock = lock

    def _emit(self, event_type: str, severity: str, path: str, extra: dict = None):
        details = {"path": path}
        if extra:
            details.update(extra)
        self._bus.publish(make_event("file_integrity", event_type, severity, details))

    def on_created(self, event):
        if event.is_directory:
            return
        path = os.path.abspath(event.src_path)
        digest = hash_file(path, self._algorithm)
        with self._lock:
            if digest:
                self._baseline[path] = digest
        self._emit("file_created", "low", path)
        logger.info("FIM: file created - %s", path)

    def on_modified(self, event):
        if event.is_directory:
            return
        path = os.path.abspath(event.src_path)
        new_digest = hash_file(path, self._algorithm)
        if new_digest is None:
            return
        with self._lock:
            old_digest = self._baseline.get(path)
            self._baseline[path] = new_digest
        if old_digest is not None and old_digest != new_digest:
            self._emit(
                "file_hash_changed",
                "high",
                path,
                {"old_hash": old_digest, "new_hash": new_digest},
            )
            logger.warning("FIM: content hash CHANGED for %s", path)
        # If old_digest is None (new file we hadn't baselined) or unchanged, stay quiet -
        # avoids noisy false positives from editors that touch mtime without changing bytes.

    def on_deleted(self, event):
        if event.is_directory:
            return
        path = os.path.abspath(event.src_path)
        with self._lock:
            self._baseline.pop(path, None)
        self._emit("file_deleted", "medium", path)
        logger.warning("FIM: file deleted - %s", path)

    def on_moved(self, event):
        if event.is_directory:
            return
        src = os.path.abspath(event.src_path)
        dest = os.path.abspath(event.dest_path)
        with self._lock:
            digest = self._baseline.pop(src, None)
            if digest:
                self._baseline[dest] = digest
        self._emit("file_moved", "medium", dest, {"old_path": src})
        logger.info("FIM: file moved %s -> %s", src, dest)


class FileIntegrityCollector:
    def __init__(self, bus: EventBus, watched_paths: list, algorithm: str = "sha256"):
        self._bus = bus
        self._watched_paths = watched_paths
        self._algorithm = algorithm
        self._observer = Observer()
        self._lock = threading.Lock()
        self._baseline: Dict[str, str] = {}
        self._stop_event = threading.Event()

    def start(self):
        for path in self._watched_paths:
            try:
                if not os.path.exists(path) and not os.path.splitext(path)[1]:
                    os.makedirs(path, exist_ok=True)
            except OSError as e:
                logger.error("Could not create watched folder '%s' (%s) - skipping it", path, e)

        logger.info("Building FIM baseline for: %s", self._watched_paths)
        self._baseline = build_baseline(self._watched_paths, self._algorithm)
        logger.info("FIM baseline built: %d files hashed", len(self._baseline))

        handler = _FIMHandler(self._bus, self._baseline, self._algorithm, self._lock)
        scheduled = 0
        for path in self._watched_paths:
            if os.path.exists(path):
                try:
                    self._observer.schedule(handler, path, recursive=True)
                    scheduled += 1
                except OSError as e:
                    logger.error("Could not watch '%s' (%s) - skipping it", path, e)
            else:
                logger.warning("Watched path '%s' still doesn't exist after setup - skipping it", path)

        if scheduled == 0:
            logger.error("No watched paths could be scheduled - File Integrity collector has nothing to monitor")
        self._observer.start()
        logger.info("File Integrity collector started (%d/%d paths watched)", scheduled, len(self._watched_paths))

    def stop(self):
        self._observer.stop()
        self._observer.join(timeout=5)
        logger.info("File Integrity collector stopped")

    def run_blocking_until_stopped(self, stop_event: threading.Event):
        """Called on its own thread from main.py. watchdog runs its own
        background thread internally, so this just waits for shutdown."""
        self.start()
        while not stop_event.is_set():
            time.sleep(0.5)
        self.stop()
