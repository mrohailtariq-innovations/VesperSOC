"""
core/logger.py

Central logging setup. Every module in the project calls get_logger(__name__)
instead of configuring logging itself, so we get one consistent format and
one log file regardless of which collector or thread is writing.
"""

import logging
import logging.handlers
import os

_CONFIGURED = False


def configure_logging(log_file: str, level: str = "INFO", enable_console: bool = True) -> None:
    """
    Must be called once, early, from main.py before any other module logs.
    Safe to call more than once (idempotent) so tests can call it too.

    enable_console: set to False when a full-screen TUI (Textual) is about
    to take over the terminal. A live TUI owns the terminal's raw/
    alternate-screen mode; anything else writing directly to stdout/stderr
    at the same time bleeds straight through and corrupts the rendered
    screen - that's exactly the garbled/split-looking terminal you get if
    this stays True while main.py's dashboard is running. With it False,
    everything still goes to the rotating log file - check
    data/soc_tool.log for anything the TUI itself can't show you.
    """
    global _CONFIGURED
    if _CONFIGURED:
        return

    os.makedirs(os.path.dirname(log_file) or ".", exist_ok=True)

    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(threadName)-20s | %(name)-28s | %(message)s"
    )

    # Rotating file handler: caps log growth on an 8GB machine (5MB x 3 backups max)
    file_handler = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    file_handler.setFormatter(fmt)
    root.addHandler(file_handler)

    if enable_console:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(fmt)
        root.addHandler(console_handler)

    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)