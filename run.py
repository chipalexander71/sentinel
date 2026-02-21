"""
Sentinel — Local Security Monitor
Entry point: wires up all core systems and launches the dashboard.

Usage:
    python run.py                    # Start with defaults
    python run.py --config my.yaml   # Custom config file
    python run.py --port 8080        # Override dashboard port
    python run.py --debug            # Flask debug mode
"""

import argparse
import logging
import signal
import sys
from pathlib import Path

from core.config import Config
from core.database import Database
from core.events import EventBus
from core.logging_config import setup_logging
from core.alerting import AlertingEngine
from core.scheduler import Scheduler
from dashboard import create_app


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sentinel — Local Security Monitor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--config", "-c",
        default="sentinel.yaml",
        help="Path to configuration file (default: sentinel.yaml)",
    )
    parser.add_argument(
        "--port", "-p",
        type=int,
        default=None,
        help="Dashboard port (overrides config)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Run Flask in debug mode",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    # ── Load configuration ───────────────────────────────────────────
    config = Config(args.config)

    # ── Setup logging ────────────────────────────────────────────────
    setup_logging(
        level=config.get("sentinel.log_level", "INFO"),
        log_file=config.get("sentinel.log_file", "./logs/sentinel.log"),
        max_bytes=config.get("sentinel.log_max_bytes", 10_485_760),
        backup_count=config.get("sentinel.log_backup_count", 5),
    )
    logger = logging.getLogger("sentinel")
    logger.info("=" * 60)
    logger.info("  SENTINEL — Local Security Monitor")
    logger.info("=" * 60)

    # ── Initialize database ──────────────────────────────────────────
    db_path = config.get("sentinel.db_path", "./data/sentinel.db")
    database = Database(db_path)
    database.initialize()

    # ── Create event bus ─────────────────────────────────────────────
    event_bus = EventBus(async_dispatch=True)
    logger.info("Event bus initialized (async mode).")

    # ── Start alerting engine ────────────────────────────────────────
    alerting = AlertingEngine(event_bus, database, config)
    alerting.start()

    # ── Start scheduler ──────────────────────────────────────────────
    scheduler = Scheduler()
    # Future phases will register scheduled jobs here:
    # scheduler.add_cron_job("daily_scan", scan_func, cron_expr="0 2 * * *")
    # scheduler.add_interval_job("process_check", proc_func, seconds=30)
    scheduler.start()

    # ── Create Flask dashboard ───────────────────────────────────────
    app = create_app(event_bus, database, config)

    host = config.get("dashboard.host", "127.0.0.1")
    port = args.port or config.get("dashboard.port", 5000)

    # ── Graceful shutdown ────────────────────────────────────────────
    def shutdown_handler(signum, frame):
        logger.info("Shutdown signal received. Cleaning up...")
        scheduler.shutdown()
        event_bus.shutdown()
        alerting.stop()
        database.close()
        logger.info("Sentinel stopped. Goodbye.")
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    # ── Launch ───────────────────────────────────────────────────────
    logger.info("Dashboard starting at http://%s:%d", host, port)
    print(f"\n  🛡️  Sentinel is running at http://{host}:{port}\n")

    app.run(
        host=host,
        port=port,
        debug=args.debug,
        use_reloader=False,  # We manage our own threads
    )


if __name__ == "__main__":
    main()
