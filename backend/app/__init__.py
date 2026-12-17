"""Flask Application Factory for CyberShield AI."""

import os
from flask import Flask

from app.config import CONFIG_MAP
from app.extensions import celery_app, cors, db, migrate
from app.utils.responses import error_response


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    env = config_name or os.getenv("FLASK_ENV", "development")
    config_cls = CONFIG_MAP.get(env, CONFIG_MAP["development"])

    app = Flask(__name__)
    app.config.from_object(config_cls)
    if env == "production":
        config_cls.validate(app.config)

    db.init_app(app)
    migrate.init_app(app, db)
    from app import models  # noqa: F401

    cors.init_app(
        app,
        resources={r"/api/*": {"origins": app.config["CORS_ORIGINS"]}},
        supports_credentials=True,
    )

    _init_celery(app)
    _register_blueprints(app)
    _register_error_handlers(app)
    _register_security_headers(app)

    from app.services.observability_service import register_observability_hooks

    register_observability_hooks(app)

    return app


def _init_celery(app: Flask) -> None:
    """Bind Celery configuration, Beat schedule, reliability options, and Flask context."""
    celery_app.conf.update(
        broker_url=app.config["CELERY_BROKER_URL"],
        result_backend=app.config["CELERY_RESULT_BACKEND"],
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        timezone="UTC",
        enable_utc=True,
        task_always_eager=app.config.get("CELERY_TASK_ALWAYS_EAGER", False),
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        task_soft_time_limit=240,
        task_time_limit=300,
        broker_transport_options={"visibility_timeout": 3600},
        beat_schedule={
            "threat-intel-periodic-sync": {
                "task": "tasks.threat_intel_periodic_sync",
                "schedule": 3600.0,
            },
            "scheduled-reports-dispatch": {
                "task": "tasks.dispatch_due_reports",
                "schedule": 1800.0,
            },
            "integrations-periodic-sync": {
                "task": "tasks.integrations_periodic_sync",
                "schedule": 900.0,
            },
        },
    )

    class FlaskTask(celery_app.Task):
        def __call__(self, *args, **kwargs):
            with app.app_context():
                return self.run(*args, **kwargs)

    celery_app.Task = FlaskTask


def _register_blueprints(app: Flask) -> None:
    """Register versioned API blueprints."""
    from app.api.v1 import api_v1_bp

    app.register_blueprint(api_v1_bp)


def _register_error_handlers(app: Flask) -> None:
    """Register global JSON error handlers."""

    @app.errorhandler(404)
    def handle_not_found(_err):
        return error_response("NOT_FOUND", "Resource not found", 404)

    @app.errorhandler(405)
    def handle_method_not_allowed(_err):
        return error_response("METHOD_NOT_ALLOWED", "Method not allowed", 405)

    @app.errorhandler(500)
    def handle_internal_error(_err):
        return error_response("INTERNAL_ERROR", "Internal server error", 500)


def _register_security_headers(app: Flask) -> None:
    """Attach defensive HTTP security headers to all responses."""

    @app.after_request
    def add_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response
