"""
Sentinel Dashboard — Flask web application factory.

Creates the Flask app with all route blueprints registered.
The dashboard runs on localhost only and provides visibility
into all Sentinel modules.

Usage:
    app = create_app(event_bus, database, config)
    app.run()
"""

import logging
from typing import TYPE_CHECKING

from flask import Flask

if TYPE_CHECKING:
    from core.config import Config
    from core.database import Database
    from core.events import EventBus

logger = logging.getLogger("sentinel.dashboard")


def create_app(
    event_bus: "EventBus",
    database: "Database",
    config: "Config",
) -> Flask:
    """
    Create and configure the Flask dashboard application.

    Stores shared objects (event bus, database, config) in app.config
    so route blueprints can access them.
    """
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )

    # Store shared objects for blueprint access
    app.config["EVENT_BUS"] = event_bus
    app.config["DATABASE"] = database
    app.config["SENTINEL_CONFIG"] = config
    app.config["SECRET_KEY"] = "sentinel-local-only"

    # Register route blueprints
    from dashboard.routes.home import home_bp
    app.register_blueprint(home_bp)

    from dashboard.routes.scanner import scanner_bp
    app.register_blueprint(scanner_bp, url_prefix="/scanner")

    from dashboard.routes.integrity import integrity_bp
    app.register_blueprint(integrity_bp, url_prefix="/integrity")

    from dashboard.routes.processes import processes_bp
    app.register_blueprint(processes_bp, url_prefix="/processes")

    from dashboard.routes.network import network_bp
    app.register_blueprint(network_bp, url_prefix="/network")

    from dashboard.routes.intel import intel_bp
    app.register_blueprint(intel_bp, url_prefix="/intel")

    from dashboard.routes.settings import settings_bp
    app.register_blueprint(settings_bp, url_prefix="/settings")

    logger.info("Dashboard app created with %d blueprints.", len(app.blueprints))
    return app
