"""Settings page — config editor, module controls, log viewer."""

from flask import Blueprint, render_template, current_app, jsonify

settings_bp = Blueprint("settings", __name__)


@settings_bp.route("/")
def index():
    config = current_app.config["SENTINEL_CONFIG"]
    return render_template("settings.html", config=config.raw)


@settings_bp.route("/api/jobs")
def api_jobs():
    """Return scheduled job status as JSON."""
    # Will be populated when scheduler is wired up
    return jsonify({"jobs": []})
