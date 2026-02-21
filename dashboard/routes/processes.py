"""Process inspector page — live process list, alerts, tree view."""

from flask import Blueprint, render_template, current_app

processes_bp = Blueprint("processes", __name__)


@processes_bp.route("/")
def index():
    db = current_app.config["DATABASE"]
    alerts = db.get_process_alerts(limit=50)
    return render_template("processes.html", alerts=alerts)
