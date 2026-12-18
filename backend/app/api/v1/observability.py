"""REST API endpoints for system readiness and centralized observability metrics."""

import csv
import io
import json

from flask import Blueprint, Response, current_app, g, request

from app.models.background import BackgroundTaskRun
from app.services.audit_service import record_audit_event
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


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


@observability_bp.route("/tasks/export", methods=["GET"])
@require_permissions("risk:read")
def export_background_tasks():
    """Export Celery BackgroundTaskRun history as formula-safe CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("format must be csv or json", "VALIDATION_ERROR", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    query = BackgroundTaskRun.query
    if status := request.args.get("status", type=str):
        query = query.filter(BackgroundTaskRun.status == status.lower())

    runs = query.order_by(BackgroundTaskRun.id.desc()).limit(limit).all()
    serialized = [
        {
            "id": r.id,
            "task_name": r.task_name,
            "celery_task_id": r.celery_task_id,
            "status": r.status,
            "attempts": r.attempts,
            "max_retries": r.max_retries,
            "error_message": r.error_message,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "completed_at": r.completed_at.isoformat() if r.completed_at else None,
        }
        for r in runs
    ]

    record_audit_event(
        event_type="observability.tasks.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="background_task_run",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"tasks": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=background-tasks.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "task_name", "celery_task_id", "status", "attempts", "max_retries", "created_at"]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("task_name")),
                _safe_csv_cell(item.get("celery_task_id")),
                _safe_csv_cell(item.get("status")),
                _safe_csv_cell(item.get("attempts")),
                _safe_csv_cell(item.get("max_retries")),
                _safe_csv_cell(item.get("created_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=background-tasks.csv"},
    )
