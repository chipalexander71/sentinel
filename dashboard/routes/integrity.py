"""File integrity page — baseline status, recent changes, monitored paths."""

from flask import Blueprint, render_template, current_app

integrity_bp = Blueprint("integrity", __name__)


@integrity_bp.route("/")
def index():
    db = current_app.config["DATABASE"]
    events = db.get_integrity_events(limit=50)
    return render_template("integrity.html", events=events)
