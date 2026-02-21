"""Scanner page — trigger scans, view results, manage YARA rules."""

from flask import Blueprint, render_template, current_app

scanner_bp = Blueprint("scanner", __name__)


@scanner_bp.route("/")
def index():
    db = current_app.config["DATABASE"]
    results = db.get_scan_results(limit=50)
    return render_template("scanner.html", results=results)
