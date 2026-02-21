"""
Sentinel Logging — Structured logging with file rotation and rich console output.

Sets up two handlers:
  1. Console — colored, human-readable output via Rich
  2. File — rotating log file with structured format

Usage:
    from core.logging_config import setup_logging
    setup_logging(level="DEBUG", log_file="./logs/sentinel.log")
"""

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path


LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)-25s | %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


def setup_logging(
    level: str = "INFO",
    log_file: str = "./logs/sentinel.log",
    max_bytes: int = 10_485_760,  # 10 MB
    backup_count: int = 5,
) -> None:
    """
    Configure logging for the entire Sentinel application.

    Args:
        level:        Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL).
        log_file:     Path to the log file.
        max_bytes:    Max log file size before rotation.
        backup_count: Number of rotated log files to keep.
    """
    log_path = Path(log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    # Clear any existing handlers (important for reload)
    root_logger.handlers.clear()

    # ── Console handler ──────────────────────────────────────────────
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.DEBUG)

    try:
        from rich.logging import RichHandler
        console_handler = RichHandler(
            level=logging.DEBUG,
            show_time=True,
            show_path=False,
            markup=True,
            rich_tracebacks=True,
        )
    except ImportError:
        # Fall back to standard formatting if Rich isn't installed
        console_formatter = logging.Formatter(LOG_FORMAT, datefmt=LOG_DATE_FORMAT)
        console_handler.setFormatter(console_formatter)

    root_logger.addHandler(console_handler)

    # ── File handler (rotating) ──────────────────────────────────────
    file_handler = RotatingFileHandler(
        str(log_path),
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    file_handler.setLevel(logging.DEBUG)
    file_formatter = logging.Formatter(LOG_FORMAT, datefmt=LOG_DATE_FORMAT)
    file_handler.setFormatter(file_formatter)
    root_logger.addHandler(file_handler)

    # Quiet down noisy third-party loggers
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    logging.getLogger("watchdog").setLevel(logging.WARNING)

    logger = logging.getLogger("sentinel")
    logger.info("Logging initialized — level=%s, file=%s", level, log_path)
