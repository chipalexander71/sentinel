"""Dashboard home page — threat summary, recent alerts, module status."""

from flask import Blueprint, render_template, current_app

home_bp = Blueprint("home", __name__)


@home_bp.route("/")
def index():
    db = current_app.config["DATABASE"]
    bus = current_app.config["EVENT_BUS"]

    # Alert counts by severity
    alert_counts = db.get_alert_counts()

    # Recent audit log entries
    recent_events = db.get_audit_log(limit=20)

    # Unacknowledged alerts
    unack_count = db.get_unacknowledged_count()

    # Threat intel stats
    intel_counts = db.get_threat_intel_count()

    # Event bus subscriber info
    subscribers = bus.subscriber_count

    return render_template(
        "dashboard.html",
        alert_counts=alert_counts,
        recent_events=recent_events,
        unack_count=unack_count,
        intel_counts=intel_counts,
        subscribers=subscribers,
    )


@home_bp.route("/api/status")
def api_status():
    """JSON endpoint for AJAX dashboard refresh."""
    db = current_app.config["DATABASE"]
    return {
        "alert_counts": db.get_alert_counts(),
        "unacknowledged": db.get_unacknowledged_count(),
        "threat_intel": db.get_threat_intel_count(),
    }
