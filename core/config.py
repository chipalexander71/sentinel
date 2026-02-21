"""
Sentinel Configuration — YAML-based config with environment variable overrides.

Loads sentinel.yaml and provides nested access via dot notation or dict-style.

Usage:
    config = Config("sentinel.yaml")
    db_path = config.get("sentinel.db_path")
    port = config.get("dashboard.port", default=5000)

    # Entire section
    scanner_cfg = config.section("scanner")

Environment overrides:
    SENTINEL_VT_API_KEY  →  virustotal.api_key
    SENTINEL_DB_PATH     →  sentinel.db_path
    SENTINEL_LOG_LEVEL   →  sentinel.log_level
    SENTINEL_DASHBOARD_PORT → dashboard.port
"""

import logging
import os
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger("sentinel.config")

# Maps environment variable names to config dot-paths
ENV_OVERRIDES = {
    "SENTINEL_VT_API_KEY": "virustotal.api_key",
    "SENTINEL_DB_PATH": "sentinel.db_path",
    "SENTINEL_LOG_LEVEL": "sentinel.log_level",
    "SENTINEL_LOG_FILE": "sentinel.log_file",
    "SENTINEL_DASHBOARD_HOST": "dashboard.host",
    "SENTINEL_DASHBOARD_PORT": "dashboard.port",
}


class Config:
    """
    Hierarchical configuration backed by a YAML file.

    Supports:
    - Dot-notation key access: config.get("scanner.max_file_size_mb")
    - Section retrieval: config.section("scanner") → dict
    - Environment variable overrides for sensitive values
    - Path expansion (~, %TEMP%, etc.)
    """

    def __init__(self, config_path: str | Path = "sentinel.yaml"):
        self._config_path = Path(config_path)
        self._data: dict = {}
        self._load()
        self._apply_env_overrides()

    def _load(self) -> None:
        """Load configuration from YAML file."""
        if not self._config_path.exists():
            logger.warning(
                "Config file not found at %s — using defaults.", self._config_path
            )
            self._data = {}
            return

        with open(self._config_path, "r", encoding="utf-8") as f:
            self._data = yaml.safe_load(f) or {}

        logger.info("Configuration loaded from %s", self._config_path)

    def _apply_env_overrides(self) -> None:
        """Override config values with environment variables where set."""
        for env_var, dot_path in ENV_OVERRIDES.items():
            value = os.environ.get(env_var)
            if value is not None:
                self._set_nested(dot_path, self._coerce_type(value))
                logger.debug("Config override: %s → %s", env_var, dot_path)

    def get(self, dot_path: str, default: Any = None) -> Any:
        """
        Retrieve a config value using dot notation.

        Args:
            dot_path: e.g. "scanner.max_file_size_mb"
            default:  Value to return if key not found.

        Returns:
            The config value or default.
        """
        keys = dot_path.split(".")
        current = self._data
        for key in keys:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return default
        return current

    def section(self, name: str) -> dict:
        """
        Get an entire config section as a dict.

        Args:
            name: Top-level section name (e.g., "scanner", "network").

        Returns:
            The section dict, or empty dict if not found.
        """
        return self._data.get(name, {})

    def _set_nested(self, dot_path: str, value: Any) -> None:
        """Set a value in the nested config dict."""
        keys = dot_path.split(".")
        current = self._data
        for key in keys[:-1]:
            if key not in current or not isinstance(current[key], dict):
                current[key] = {}
            current = current[key]
        current[keys[-1]] = value

    @staticmethod
    def _coerce_type(value: str) -> Any:
        """Attempt to coerce string env values to appropriate Python types."""
        if value.lower() in ("true", "yes"):
            return True
        if value.lower() in ("false", "no"):
            return False
        try:
            return int(value)
        except ValueError:
            pass
        try:
            return float(value)
        except ValueError:
            pass
        return value

    def expand_path(self, path_str: str) -> Path:
        """
        Expand a path string with user home (~) and Windows env vars (%TEMP%, etc.).

        Args:
            path_str: Raw path string from config.

        Returns:
            Resolved Path object.
        """
        expanded = os.path.expanduser(os.path.expandvars(path_str))
        return Path(expanded).resolve()

    def get_monitored_paths(self) -> list[dict]:
        """
        Get integrity-monitored paths with expanded filesystem paths.

        Returns:
            List of dicts with 'path' (as resolved Path), 'recursive', 'alert_on'.
        """
        raw_paths = self.get("integrity.monitored_paths", [])
        result = []
        for entry in raw_paths:
            resolved = self.expand_path(entry["path"])
            result.append({
                "path": resolved,
                "recursive": entry.get("recursive", True),
                "alert_on": entry.get("alert_on", ["created", "modified", "deleted"]),
            })
        return result

    def get_scan_profile(self, profile_name: str) -> list[Path]:
        """
        Get scan paths for a named profile, expanded.

        Args:
            profile_name: e.g., "quick", "full"

        Returns:
            List of resolved Paths.
        """
        raw = self.get(f"scanner.scan_profiles.{profile_name}", [])
        return [self.expand_path(p) for p in raw]

    def reload(self) -> None:
        """Reload configuration from disk."""
        logger.info("Reloading configuration...")
        self._load()
        self._apply_env_overrides()

    @property
    def raw(self) -> dict:
        """Access the raw config dict (for serialization or debugging)."""
        return self._data

    def __repr__(self) -> str:
        return f"Config(path={self._config_path}, sections={list(self._data.keys())})"
