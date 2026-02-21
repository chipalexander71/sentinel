"""Network monitor page — active connections, alerts, traffic analysis."""

from flask import Blueprint, render_template, current_app

network_bp = Blueprint("network", __name__)


@network_bp.route("/")
def index():
    db = current_app.config["DATABASE"]
    alerts = db.get_network_alerts(limit=50)
    return render_template("network.html", alerts=alerts)
