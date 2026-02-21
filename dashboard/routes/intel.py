"""Threat intel page — VT lookups, blocklist status, manual lookups."""

from flask import Blueprint, render_template, current_app

intel_bp = Blueprint("intel", __name__)


@intel_bp.route("/")
def index():
    db = current_app.config["DATABASE"]
    intel_counts = db.get_threat_intel_count()
    return render_template("intel.html", intel_counts=intel_counts)
