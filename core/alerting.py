"""
Sentinel Alerting Engine — Dispatches alerts based on event severity.

Subscribes to the event bus and routes alerts to the appropriate channels:
  - info:     Log only
  - low:      Log + dashboard indicator
  - medium:   Log + dashboard + desktop notification
  - high:     Log + dashboard + desktop notification + sound
  - critical: All of the above + optional email

Usage:
    alerting = AlertingEngine(event_bus, database, config)
    alerting.start()  # Subscribes to "*" on the event bus
"""

import logging
import smtplib
from email.mime.text import MIMEText
from threading import Thread
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from core.config import Config
    from core.database import Database
    from core.events import EventBus, SentinelEvent

logger = logging.getLogger("sentinel.alerting")


class AlertingEngine:
    """
    Central alert dispatcher.

    Listens to all events on the bus and takes action based on severity.
    Also persists every event to the audit log for historical review.
    """

    SEVERITY_RANK = {
        "info": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }

    def __init__(self, event_bus: "EventBus", database: "Database", config: "Config"):
        self._bus = event_bus
        self._db = database
        self._config = config

    def start(self) -> None:
        """Subscribe to all events on the bus."""
        self._bus.subscribe("*", self._handle_event)
        logger.info("Alerting engine started — listening to all events.")

    def _handle_event(self, event: "SentinelEvent") -> None:
        """Route an event to the appropriate alert channels."""
        # Always persist to audit log
        self._persist_event(event)

        rank = self.SEVERITY_RANK.get(event.severity, 0)

        # Low+ → dashboard gets it automatically via DB
        # Medium+ → desktop notification
        if rank >= 2:
            self._desktop_notify(event)

        # High+ → sound
        if rank >= 3:
            self._play_sound(event)

        # Critical → email
        if rank >= 4:
            self._send_email(event)

    def _persist_event(self, event: "SentinelEvent") -> None:
        """Write event to the audit log table."""
        try:
            self._db.insert_audit_event(
                event_id=event.event_id,
                event_type=event.event_type,
                source_module=event.source_module,
                severity=event.severity,
                data=event.data,
                correlation_id=event.correlation_id,
            )
        except Exception:
            logger.exception("Failed to persist event %s to audit log.", event.event_id)

    def _desktop_notify(self, event: "SentinelEvent") -> None:
        """Send a desktop notification (non-blocking)."""
        if not self._config.get("alerting.desktop_notifications", True):
            return

        def _notify():
            try:
                from plyer import notification

                title = f"Sentinel [{event.severity.upper()}]"
                message = (
                    f"{event.event_type} — {event.source_module}\n"
                    f"{_summarize_data(event.data)}"
                )

                notification.notify(
                    title=title,
                    message=message[:256],  # Windows toast limit
                    app_name="Sentinel",
                    timeout=10,
                )
                logger.debug("Desktop notification sent for event %s", event.event_id)
            except ImportError:
                logger.warning("plyer not installed — desktop notifications unavailable.")
            except Exception:
                logger.exception("Failed to send desktop notification.")

        Thread(target=_notify, daemon=True).start()

    def _play_sound(self, event: "SentinelEvent") -> None:
        """Play an alert sound for high-severity events."""
        if not self._config.get("alerting.sound_on_critical", True):
            return

        def _beep():
            try:
                import platform
                if platform.system() == "Windows":
                    import winsound
                    # 1000 Hz for 300ms
                    winsound.Beep(1000, 300)
                else:
                    # Unix terminal bell
                    print("\a", end="", flush=True)
            except Exception:
                logger.debug("Could not play alert sound.")

        Thread(target=_beep, daemon=True).start()

    def _send_email(self, event: "SentinelEvent") -> None:
        """Send an email alert for critical events."""
        email_cfg = self._config.section("alerting").get("email", {})
        if not email_cfg.get("enabled", False):
            return

        def _email():
            try:
                subject = f"[SENTINEL CRITICAL] {event.event_type} — {event.source_module}"
                body = (
                    f"Event Type: {event.event_type}\n"
                    f"Source: {event.source_module}\n"
                    f"Severity: {event.severity}\n"
                    f"Time: {event.timestamp.isoformat()}\n"
                    f"Correlation ID: {event.correlation_id}\n\n"
                    f"Details:\n{_format_data(event.data)}"
                )

                msg = MIMEText(body)
                msg["Subject"] = subject
                msg["From"] = email_cfg["from_addr"]
                msg["To"] = email_cfg["to_addr"]

                with smtplib.SMTP(email_cfg["smtp_server"], email_cfg["smtp_port"]) as server:
                    server.starttls()
                    server.send_message(msg)

                logger.info("Email alert sent for critical event %s", event.event_id)
            except Exception:
                logger.exception("Failed to send email alert.")

        Thread(target=_email, daemon=True).start()

    def stop(self) -> None:
        """Unsubscribe from the event bus."""
        self._bus.unsubscribe("*", self._handle_event)
        logger.info("Alerting engine stopped.")


def _summarize_data(data: dict, max_len: int = 200) -> str:
    """Create a brief summary string from event data."""
    parts = []
    for key, value in data.items():
        s = f"{key}: {value}"
        parts.append(s)
    result = " | ".join(parts)
    return result[:max_len] if len(result) > max_len else result


def _format_data(data: dict) -> str:
    """Format event data for email body."""
    lines = []
    for key, value in data.items():
        lines.append(f"  {key}: {value}")
    return "\n".join(lines) if lines else "  (no additional data)"
