"""
Sentinel Database — SQLite storage layer for all persistent data.

Manages all tables: scan results, file baselines, process snapshots,
network connections, VirusTotal cache, threat intel, and the audit log.

Usage:
    db = Database("./data/sentinel.db")
    db.initialize()

    # Insert a scan result
    db.insert_scan_result(file_path="/tmp/bad.exe", rule_name="Trojan_Generic", ...)

    # Query recent events
    events = db.get_audit_log(limit=50, severity="high")
"""

import json
import logging
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator

logger = logging.getLogger("sentinel.database")


class Database:
    """
    SQLite database manager for Sentinel.

    Thread-safe via check_same_thread=False and WAL journal mode.
    All timestamps stored as ISO-8601 UTC strings.
    """

    def __init__(self, db_path: str | Path = "./data/sentinel.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection | None = None

    def initialize(self) -> None:
        """Create the database connection and all tables."""
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            detect_types=sqlite3.PARSE_DECLTYPES,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._create_tables()
        logger.info("Database initialized at %s", self.db_path)

    @contextmanager
    def _cursor(self) -> Generator[sqlite3.Cursor, None, None]:
        """Context manager for database cursor with auto-commit."""
        cursor = self._conn.cursor()
        try:
            yield cursor
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def _create_tables(self) -> None:
        """Create all database tables if they don't exist."""
        with self._cursor() as cur:
            # -- YARA scan results --
            cur.execute("""
                CREATE TABLE IF NOT EXISTS scan_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    file_hash TEXT,
                    file_size INTEGER,
                    rule_name TEXT NOT NULL,
                    rule_tags TEXT,
                    match_strings TEXT,
                    severity TEXT DEFAULT 'medium',
                    timestamp TEXT NOT NULL,
                    acknowledged INTEGER DEFAULT 0
                )
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_scan_results_timestamp
                ON scan_results(timestamp DESC)
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_scan_results_severity
                ON scan_results(severity)
            """)

            # -- File integrity baselines --
            cur.execute("""
                CREATE TABLE IF NOT EXISTS file_baselines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_path TEXT NOT NULL UNIQUE,
                    sha256 TEXT NOT NULL,
                    file_size INTEGER,
                    mtime TEXT,
                    last_verified TEXT NOT NULL,
                    monitor_profile TEXT DEFAULT 'default'
                )
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_baselines_path
                ON file_baselines(file_path)
            """)

            # -- Integrity change events --
            cur.execute("""
                CREATE TABLE IF NOT EXISTS integrity_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_path TEXT NOT NULL,
                    change_type TEXT NOT NULL,
                    old_hash TEXT,
                    new_hash TEXT,
                    old_size INTEGER,
                    new_size INTEGER,
                    timestamp TEXT NOT NULL,
                    acknowledged INTEGER DEFAULT 0
                )
            """)

            # -- Process snapshots --
            cur.execute("""
                CREATE TABLE IF NOT EXISTS process_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    snapshot_time TEXT NOT NULL,
                    pid INTEGER NOT NULL,
                    name TEXT,
                    exe_path TEXT,
                    cmdline TEXT,
                    parent_pid INTEGER,
                    username TEXT,
                    cpu_percent REAL,
                    memory_mb REAL,
                    exe_hash TEXT,
                    create_time TEXT
                )
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_proc_snapshot_time
                ON process_snapshots(snapshot_time DESC)
            """)

            # -- Process alerts --
            cur.execute("""
                CREATE TABLE IF NOT EXISTS process_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pid INTEGER NOT NULL,
                    name TEXT,
                    exe_path TEXT,
                    alert_type TEXT NOT NULL,
                    detail TEXT,
                    severity TEXT DEFAULT 'medium',
                    timestamp TEXT NOT NULL,
                    acknowledged INTEGER DEFAULT 0
                )
            """)

            # -- Network connections --
            cur.execute("""
                CREATE TABLE IF NOT EXISTS network_connections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    local_addr TEXT,
                    local_port INTEGER,
                    remote_addr TEXT,
                    remote_port INTEGER,
                    status TEXT,
                    pid INTEGER,
                    process_name TEXT,
                    protocol TEXT DEFAULT 'tcp',
                    timestamp TEXT NOT NULL
                )
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_net_conn_timestamp
                ON network_connections(timestamp DESC)
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_net_conn_remote
                ON network_connections(remote_addr)
            """)

            # -- Network alerts --
            cur.execute("""
                CREATE TABLE IF NOT EXISTS network_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    remote_addr TEXT,
                    remote_port INTEGER,
                    pid INTEGER,
                    process_name TEXT,
                    alert_type TEXT NOT NULL,
                    detail TEXT,
                    severity TEXT DEFAULT 'medium',
                    timestamp TEXT NOT NULL,
                    acknowledged INTEGER DEFAULT 0
                )
            """)

            # -- VirusTotal cache --
            cur.execute("""
                CREATE TABLE IF NOT EXISTS vt_cache (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    lookup_type TEXT NOT NULL,
                    lookup_key TEXT NOT NULL,
                    result_json TEXT,
                    positives INTEGER DEFAULT 0,
                    total_scanners INTEGER DEFAULT 0,
                    timestamp TEXT NOT NULL,
                    UNIQUE(lookup_type, lookup_key)
                )
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_vt_cache_key
                ON vt_cache(lookup_type, lookup_key)
            """)

            # -- Threat intelligence (blocklists) --
            cur.execute("""
                CREATE TABLE IF NOT EXISTS threat_intel (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    indicator_type TEXT NOT NULL,
                    indicator_value TEXT NOT NULL,
                    source TEXT,
                    description TEXT,
                    last_updated TEXT NOT NULL,
                    UNIQUE(indicator_type, indicator_value)
                )
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_threat_intel_lookup
                ON threat_intel(indicator_type, indicator_value)
            """)

            # -- Audit log (all events) --
            cur.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    source_module TEXT,
                    severity TEXT,
                    data_json TEXT,
                    correlation_id TEXT,
                    timestamp TEXT NOT NULL
                )
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_audit_timestamp
                ON audit_log(timestamp DESC)
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_audit_severity
                ON audit_log(severity)
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_audit_event_type
                ON audit_log(event_type)
            """)

            # -- Configuration store (for dashboard-editable settings) --
            cur.execute("""
                CREATE TABLE IF NOT EXISTS config (
                    key TEXT PRIMARY KEY,
                    value TEXT,
                    updated_at TEXT
                )
            """)

        logger.debug("All database tables created/verified.")

    # ─── Scan Results ─────────────────────────────────────────────────────

    def insert_scan_result(
        self,
        scan_id: str,
        file_path: str,
        rule_name: str,
        file_hash: str = "",
        file_size: int = 0,
        rule_tags: list[str] | None = None,
        match_strings: list[str] | None = None,
        severity: str = "medium",
    ) -> int:
        """Insert a YARA scan match result. Returns the row ID."""
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO scan_results
                   (scan_id, file_path, file_hash, file_size, rule_name,
                    rule_tags, match_strings, severity, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    scan_id,
                    file_path,
                    file_hash,
                    file_size,
                    rule_name,
                    json.dumps(rule_tags or []),
                    json.dumps(match_strings or []),
                    severity,
                    _now(),
                ),
            )
            return cur.lastrowid

    def get_scan_results(
        self, limit: int = 100, severity: str | None = None
    ) -> list[dict]:
        """Get recent scan results, optionally filtered by severity."""
        query = "SELECT * FROM scan_results"
        params: list[Any] = []
        if severity:
            query += " WHERE severity = ?"
            params.append(severity)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._cursor() as cur:
            cur.execute(query, params)
            return [dict(row) for row in cur.fetchall()]

    # ─── File Baselines ───────────────────────────────────────────────────

    def upsert_baseline(
        self, file_path: str, sha256: str, file_size: int, mtime: str
    ) -> None:
        """Insert or update a file baseline hash."""
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO file_baselines (file_path, sha256, file_size, mtime, last_verified)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(file_path)
                   DO UPDATE SET sha256=?, file_size=?, mtime=?, last_verified=?""",
                (file_path, sha256, file_size, mtime, _now(),
                 sha256, file_size, mtime, _now()),
            )

    def get_baseline(self, file_path: str) -> dict | None:
        """Get the baseline record for a file."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM file_baselines WHERE file_path = ?", (file_path,)
            )
            row = cur.fetchone()
            return dict(row) if row else None

    def get_all_baselines(self) -> list[dict]:
        """Get all file baselines."""
        with self._cursor() as cur:
            cur.execute("SELECT * FROM file_baselines ORDER BY file_path")
            return [dict(row) for row in cur.fetchall()]

    def delete_baseline(self, file_path: str) -> None:
        """Remove a baseline entry."""
        with self._cursor() as cur:
            cur.execute("DELETE FROM file_baselines WHERE file_path = ?", (file_path,))

    # ─── Integrity Events ─────────────────────────────────────────────────

    def insert_integrity_event(
        self,
        file_path: str,
        change_type: str,
        old_hash: str = "",
        new_hash: str = "",
        old_size: int = 0,
        new_size: int = 0,
    ) -> int:
        """Log a file integrity change event."""
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO integrity_events
                   (file_path, change_type, old_hash, new_hash,
                    old_size, new_size, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (file_path, change_type, old_hash, new_hash,
                 old_size, new_size, _now()),
            )
            return cur.lastrowid

    def get_integrity_events(self, limit: int = 100) -> list[dict]:
        """Get recent integrity change events."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM integrity_events ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            )
            return [dict(row) for row in cur.fetchall()]

    # ─── Process Alerts ───────────────────────────────────────────────────

    def insert_process_alert(
        self,
        pid: int,
        name: str,
        exe_path: str,
        alert_type: str,
        detail: str = "",
        severity: str = "medium",
    ) -> int:
        """Log a process alert."""
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO process_alerts
                   (pid, name, exe_path, alert_type, detail, severity, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (pid, name, exe_path, alert_type, detail, severity, _now()),
            )
            return cur.lastrowid

    def get_process_alerts(self, limit: int = 100) -> list[dict]:
        """Get recent process alerts."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM process_alerts ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            )
            return [dict(row) for row in cur.fetchall()]

    # ─── Network ──────────────────────────────────────────────────────────

    def insert_network_connection(
        self,
        local_addr: str,
        local_port: int,
        remote_addr: str,
        remote_port: int,
        status: str,
        pid: int,
        process_name: str,
        protocol: str = "tcp",
    ) -> int:
        """Log a network connection."""
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO network_connections
                   (local_addr, local_port, remote_addr, remote_port,
                    status, pid, process_name, protocol, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (local_addr, local_port, remote_addr, remote_port,
                 status, pid, process_name, protocol, _now()),
            )
            return cur.lastrowid

    def insert_network_alert(
        self,
        remote_addr: str,
        remote_port: int,
        pid: int,
        process_name: str,
        alert_type: str,
        detail: str = "",
        severity: str = "medium",
    ) -> int:
        """Log a network alert."""
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO network_alerts
                   (remote_addr, remote_port, pid, process_name,
                    alert_type, detail, severity, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (remote_addr, remote_port, pid, process_name,
                 alert_type, detail, severity, _now()),
            )
            return cur.lastrowid

    def get_network_alerts(self, limit: int = 100) -> list[dict]:
        """Get recent network alerts."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM network_alerts ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            )
            return [dict(row) for row in cur.fetchall()]

    # ─── VirusTotal Cache ─────────────────────────────────────────────────

    def cache_vt_result(
        self,
        lookup_type: str,
        lookup_key: str,
        result_json: str,
        positives: int = 0,
        total_scanners: int = 0,
    ) -> None:
        """Cache a VirusTotal lookup result."""
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO vt_cache
                   (lookup_type, lookup_key, result_json, positives,
                    total_scanners, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(lookup_type, lookup_key)
                   DO UPDATE SET result_json=?, positives=?,
                                 total_scanners=?, timestamp=?""",
                (lookup_type, lookup_key, result_json, positives,
                 total_scanners, _now(),
                 result_json, positives, total_scanners, _now()),
            )

    def get_vt_cache(self, lookup_type: str, lookup_key: str) -> dict | None:
        """Get a cached VT result."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM vt_cache WHERE lookup_type = ? AND lookup_key = ?",
                (lookup_type, lookup_key),
            )
            row = cur.fetchone()
            return dict(row) if row else None

    # ─── Threat Intel ─────────────────────────────────────────────────────

    def upsert_threat_indicator(
        self,
        indicator_type: str,
        indicator_value: str,
        source: str = "",
        description: str = "",
    ) -> None:
        """Insert or update a threat intelligence indicator."""
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO threat_intel
                   (indicator_type, indicator_value, source, description, last_updated)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(indicator_type, indicator_value)
                   DO UPDATE SET source=?, description=?, last_updated=?""",
                (indicator_type, indicator_value, source, description, _now(),
                 source, description, _now()),
            )

    def check_threat_indicator(
        self, indicator_type: str, indicator_value: str
    ) -> dict | None:
        """Check if an indicator is in the threat intel database."""
        with self._cursor() as cur:
            cur.execute(
                """SELECT * FROM threat_intel
                   WHERE indicator_type = ? AND indicator_value = ?""",
                (indicator_type, indicator_value),
            )
            row = cur.fetchone()
            return dict(row) if row else None

    def get_threat_intel_count(self) -> dict[str, int]:
        """Get counts of threat indicators by type."""
        with self._cursor() as cur:
            cur.execute(
                """SELECT indicator_type, COUNT(*) as count
                   FROM threat_intel GROUP BY indicator_type"""
            )
            return {row["indicator_type"]: row["count"] for row in cur.fetchall()}

    # ─── Audit Log ────────────────────────────────────────────────────────

    def insert_audit_event(
        self,
        event_id: str,
        event_type: str,
        source_module: str,
        severity: str,
        data: dict,
        correlation_id: str,
    ) -> int:
        """Log an event to the audit trail."""
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO audit_log
                   (event_id, event_type, source_module, severity,
                    data_json, correlation_id, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (event_id, event_type, source_module, severity,
                 json.dumps(data), correlation_id, _now()),
            )
            return cur.lastrowid

    def get_audit_log(
        self,
        limit: int = 100,
        severity: str | None = None,
        event_type: str | None = None,
    ) -> list[dict]:
        """Get recent audit log entries with optional filters."""
        query = "SELECT * FROM audit_log WHERE 1=1"
        params: list[Any] = []
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._cursor() as cur:
            cur.execute(query, params)
            return [dict(row) for row in cur.fetchall()]

    # ─── Summary Queries (for Dashboard) ──────────────────────────────────

    def get_alert_counts(self) -> dict[str, int]:
        """Get total alert counts by severity across all alert tables."""
        counts = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
        with self._cursor() as cur:
            for table in ["scan_results", "process_alerts", "network_alerts"]:
                cur.execute(
                    f"SELECT severity, COUNT(*) as cnt FROM {table} GROUP BY severity"
                )
                for row in cur.fetchall():
                    sev = row["severity"]
                    if sev in counts:
                        counts[sev] += row["cnt"]
        return counts

    def get_unacknowledged_count(self) -> int:
        """Count all unacknowledged alerts."""
        total = 0
        with self._cursor() as cur:
            for table in [
                "scan_results",
                "integrity_events",
                "process_alerts",
                "network_alerts",
            ]:
                cur.execute(
                    f"SELECT COUNT(*) as cnt FROM {table} WHERE acknowledged = 0"
                )
                total += cur.fetchone()["cnt"]
        return total

    # ─── Maintenance ──────────────────────────────────────────────────────

    def vacuum(self) -> None:
        """Reclaim unused space in the database."""
        self._conn.execute("VACUUM")
        logger.info("Database vacuumed.")

    def prune_old_data(self, days: int = 30) -> int:
        """Delete records older than N days. Returns total rows deleted."""
        from datetime import timedelta
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        total = 0
        tables = [
            "network_connections",
            "process_snapshots",
            "audit_log",
        ]
        with self._cursor() as cur:
            for table in tables:
                cur.execute(
                    f"DELETE FROM {table} WHERE timestamp < ?", (cutoff,)
                )
                total += cur.rowcount
        logger.info("Pruned %d old records (cutoff: %d days).", total, days)
        return total

    def close(self) -> None:
        """Close the database connection."""
        if self._conn:
            self._conn.close()
            logger.info("Database connection closed.")


def _now() -> str:
    """Current UTC timestamp as ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()
