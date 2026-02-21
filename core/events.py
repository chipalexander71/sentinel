"""
Sentinel Event Bus — Central pub/sub system for inter-module communication.

All modules publish events to the bus and subscribe to event types they care about.
This keeps modules decoupled: the YARA scanner doesn't need to know about the
VirusTotal client — it just publishes a FILE_SCANNED event and the VT module
picks it up if it's subscribed.

Usage:
    bus = EventBus()

    # Subscribe to events
    bus.subscribe("THREAT_DETECTED", my_handler)
    bus.subscribe("*", my_catch_all_handler)  # wildcard

    # Publish events
    bus.publish(SentinelEvent(
        event_type="THREAT_DETECTED",
        source_module="yara_scanner",
        severity="high",
        data={"file_path": "/path/to/bad.exe", "rule": "Trojan_Generic"}
    ))
"""

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable
from threading import Lock
from queue import Queue, Empty
from threading import Thread

logger = logging.getLogger("sentinel.events")


class Severity(str, Enum):
    """Alert severity levels, from least to most urgent."""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventType(str, Enum):
    """Standard event types published across the system."""
    # Scanner events
    SCAN_STARTED = "SCAN_STARTED"
    SCAN_COMPLETE = "SCAN_COMPLETE"
    FILE_SCANNED = "FILE_SCANNED"
    YARA_MATCH = "YARA_MATCH"

    # Integrity events
    INTEGRITY_CHANGE = "INTEGRITY_CHANGE"
    BASELINE_CREATED = "BASELINE_CREATED"
    BASELINE_VERIFIED = "BASELINE_VERIFIED"

    # Process events
    PROC_FLAGGED = "PROC_FLAGGED"
    PROC_SNAPSHOT = "PROC_SNAPSHOT"
    PROC_NAME_SPOOF = "PROC_NAME_SPOOF"
    PROC_SUSPICIOUS_PARENT = "PROC_SUSPICIOUS_PARENT"

    # Network events
    NET_CONNECTION = "NET_CONNECTION"
    NET_ALERT = "NET_ALERT"
    NET_BEACONING = "NET_BEACONING"
    NET_EXFIL = "NET_EXFIL"

    # VirusTotal events
    VT_RESULT = "VT_RESULT"
    VT_LOOKUP_QUEUED = "VT_LOOKUP_QUEUED"

    # System events
    THREAT_DETECTED = "THREAT_DETECTED"
    CONFIG_CHANGED = "CONFIG_CHANGED"
    MODULE_STARTED = "MODULE_STARTED"
    MODULE_STOPPED = "MODULE_STOPPED"
    MODULE_ERROR = "MODULE_ERROR"


@dataclass
class SentinelEvent:
    """
    Immutable event object passed through the event bus.

    Attributes:
        event_type:     One of the EventType values (or a custom string).
        source_module:  Name of the module that generated this event.
        severity:       How urgent this event is.
        data:           Module-specific payload (dict).
        timestamp:      When the event was created (UTC).
        correlation_id: Links related events across modules. If a YARA match
                        triggers a VT lookup, both events share the same ID.
        event_id:       Unique identifier for this specific event instance.
    """
    event_type: str
    source_module: str
    severity: str = Severity.INFO
    data: dict = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    correlation_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])

    def __post_init__(self):
        # Accept string severity and normalize to enum value
        if isinstance(self.severity, Severity):
            self.severity = self.severity.value
        elif isinstance(self.severity, str):
            self.severity = self.severity.lower()

    def to_dict(self) -> dict:
        """Serialize for database storage or JSON output."""
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "source_module": self.source_module,
            "severity": self.severity,
            "data": self.data,
            "timestamp": self.timestamp.isoformat(),
            "correlation_id": self.correlation_id,
        }

    @property
    def is_threat(self) -> bool:
        """Quick check if this event represents a detected threat."""
        return self.severity in (Severity.HIGH.value, Severity.CRITICAL.value)


# Type alias for event handler callbacks
EventHandler = Callable[[SentinelEvent], None]


class EventBus:
    """
    Thread-safe publish/subscribe event bus.

    Supports synchronous dispatch (default) and async queue-based dispatch.
    Handlers are called in registration order. Exceptions in one handler
    don't prevent other handlers from being called.

    Wildcard subscriptions:
        bus.subscribe("*", handler)  # receives ALL events
    """

    def __init__(self, async_dispatch: bool = False):
        """
        Args:
            async_dispatch: If True, events are queued and dispatched by a
                           background thread instead of blocking the publisher.
        """
        self._subscribers: dict[str, list[EventHandler]] = {}
        self._lock = Lock()
        self._event_history: list[SentinelEvent] = []
        self._history_limit = 1000
        self._async = async_dispatch
        self._queue: Queue | None = None
        self._worker: Thread | None = None
        self._running = False

        if self._async:
            self._start_async_worker()

    def _start_async_worker(self):
        """Start background thread for async event dispatch."""
        self._queue = Queue()
        self._running = True
        self._worker = Thread(target=self._dispatch_loop, daemon=True, name="EventBus-Worker")
        self._worker.start()
        logger.debug("Async event dispatch worker started.")

    def _dispatch_loop(self):
        """Background loop that processes queued events."""
        while self._running:
            try:
                event = self._queue.get(timeout=0.5)
                self._dispatch(event)
                self._queue.task_done()
            except Empty:
                continue

    def subscribe(self, event_type: str, handler: EventHandler) -> None:
        """
        Register a handler for a specific event type.

        Args:
            event_type: The event type to listen for, or "*" for all events.
            handler:    Callable that accepts a SentinelEvent.
        """
        with self._lock:
            if event_type not in self._subscribers:
                self._subscribers[event_type] = []
            if handler not in self._subscribers[event_type]:
                self._subscribers[event_type].append(handler)
                logger.debug(
                    "Handler %s subscribed to '%s'", handler.__name__, event_type
                )

    def unsubscribe(self, event_type: str, handler: EventHandler) -> None:
        """Remove a handler from an event type."""
        with self._lock:
            if event_type in self._subscribers:
                try:
                    self._subscribers[event_type].remove(handler)
                    logger.debug(
                        "Handler %s unsubscribed from '%s'",
                        handler.__name__,
                        event_type,
                    )
                except ValueError:
                    pass

    def publish(self, event: SentinelEvent) -> None:
        """
        Publish an event to all registered handlers.

        In sync mode, handlers are called immediately in the publisher's thread.
        In async mode, the event is queued for background dispatch.
        """
        # Store in history ring buffer
        self._event_history.append(event)
        if len(self._event_history) > self._history_limit:
            self._event_history = self._event_history[-self._history_limit:]

        logger.info(
            "Event published: [%s] %s from %s (severity=%s, cid=%s)",
            event.event_id[:8],
            event.event_type,
            event.source_module,
            event.severity,
            event.correlation_id[:8],
        )

        if self._async and self._queue is not None:
            self._queue.put(event)
        else:
            self._dispatch(event)

    def _dispatch(self, event: SentinelEvent) -> None:
        """Dispatch an event to matching handlers."""
        with self._lock:
            # Collect matching handlers: specific type + wildcard
            handlers = list(self._subscribers.get(event.event_type, []))
            handlers.extend(self._subscribers.get("*", []))

        for handler in handlers:
            try:
                handler(event)
            except Exception:
                logger.exception(
                    "Handler %s raised exception processing event %s",
                    handler.__name__,
                    event.event_id,
                )

    def get_recent_events(
        self,
        count: int = 50,
        event_type: str | None = None,
        severity: str | None = None,
        source_module: str | None = None,
    ) -> list[SentinelEvent]:
        """
        Retrieve recent events from the in-memory history, with optional filters.

        Args:
            count:         Max number of events to return.
            event_type:    Filter by event type.
            severity:      Filter by minimum severity.
            source_module: Filter by originating module.

        Returns:
            List of matching events, most recent first.
        """
        severity_order = [s.value for s in Severity]
        events = reversed(self._event_history)

        results = []
        for e in events:
            if event_type and e.event_type != event_type:
                continue
            if source_module and e.source_module != source_module:
                continue
            if severity:
                min_idx = severity_order.index(severity.lower())
                evt_idx = severity_order.index(e.severity)
                if evt_idx < min_idx:
                    continue
            results.append(e)
            if len(results) >= count:
                break

        return results

    @property
    def subscriber_count(self) -> dict[str, int]:
        """Returns a dict of event_type -> number of subscribers."""
        with self._lock:
            return {k: len(v) for k, v in self._subscribers.items()}

    def shutdown(self) -> None:
        """Gracefully stop the async dispatch worker."""
        if self._async:
            self._running = False
            if self._worker:
                self._worker.join(timeout=2.0)
                logger.debug("Event bus worker stopped.")
