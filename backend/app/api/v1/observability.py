"""REST API endpoints for system readiness and centralized observability metrics."""

from flask import Blueprint, current_app

from app.services.observability_service import (
    check_database_health,
    check_redis_health,
    get_observability_snapshot,
)
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

observability_bp = Blueprint("observability", __name__, url_prefix="/observability")


@observability_bp.route("/ready", methods=["GET"])
def readiness_endpoint():
    """Readiness probe verifying database and Redis connectivity."""
    db_status = check_database_health()
    redis_status = check_redis_health(current_app.config.get("REDIS_URL", ""))
    if db_status["status"] != "healthy":
        return error_response("Database unavailable", "SERVICE_UNAVAILABLE", 503)
    return success_response({"status": "ready", "database": db_status, "redis": redis_status})


@observability_bp.route("/metrics", methods=["GET"])
@require_permissions("risk:read")
def metrics_endpoint():
    """Return real observed platform latency, throughput, ML, and health metrics."""
    snapshot = get_observability_snapshot(current_app.config.get("REDIS_URL", ""))
    return success_response(snapshot)
