import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.logger import configure_logging  # noqa: E402

configure_logging("data/pytest_run.log", "WARNING")
