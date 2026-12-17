"""Liveness and readiness health check endpoints."""

from datetime import datetime, timezone
from flask import Blueprint, current_app
from sqlalchemy import text

from app.extensions import db, get_redis_client
from app.utils.responses import error_response, success_response

health_bp = Blueprint("health", __name__, url_prefix="/health")


@health_bp.get("")
def health_check():
    """Return service liveness and dependency readiness status."""
    checks = {"database": "unknown", "redis": "unknown"}

    try:
        db.session.execute(text("SELECT 1"))
        checks["database"] = "up"
    except Exception as exc:  # pragma: no cover - defensive fallback
        checks["database"] = f"down: {type(exc).__name__}"

    if current_app.config.get("TESTING"):
        checks["redis"] = "skipped_in_test"
    else:
        try:
            client = get_redis_client(current_app.config["REDIS_URL"])
            client.ping()
            checks["redis"] = "up"
        except Exception as exc:  # pragma: no cover - defensive fallback
            checks["redis"] = f"down: {type(exc).__name__}"

    db_ok = checks["database"] == "up"
    redis_ok = checks["redis"] in ("up", "skipped_in_test")
    status = "healthy" if (db_ok and redis_ok) else "degraded"

    payload = {
        "service": "cybershield-ai-api",
        "status": status,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dependencies": checks,
    }

    if status == "healthy":
        return success_response(data=payload, status_code=200)
    return error_response(
        code="SERVICE_DEGRADED",
        message="One or more dependencies are unavailable",
        status_code=503,
        details=payload,
    )
