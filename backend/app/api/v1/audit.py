"""Security audit log query endpoint."""

import csv
from datetime import datetime, timedelta, timezone
import io
import json

from flask import Blueprint, Response, g, request
from sqlalchemy import func

from app.extensions import db
from app.models.audit import AuditLog
from app.services.audit_service import record_audit_event
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

audit_bp = Blueprint("audit", __name__, url_prefix="/audit")


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _serialize_audit(entry: AuditLog) -> dict:
    return {
        "id": entry.id,
        "actor_id": entry.actor_id,
        "actor_email": entry.actor_email,
        "actor_ip": entry.actor_ip,
        "event_type": entry.event_type,
        "outcome": entry.outcome,
        "resource_type": entry.resource_type,
        "resource_id": entry.resource_id,
        "details": entry.details_json or {},
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
    }


@audit_bp.get("/summary")
@require_permissions("audit:read")
def audit_summary():
    """Return aggregated security audit analytics over a configurable lookback window."""
    hours = request.args.get("hours", 24, type=int)
    if hours is None or hours < 1 or hours > 720:
        return error_response("VALIDATION_ERROR", "hours must be between 1 and 720", 400)

    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    base_query = AuditLog.query.filter(AuditLog.created_at >= cutoff)
    total_events = base_query.count()

    outcome_rows = (
        db.session.query(AuditLog.outcome, func.count(AuditLog.id))
        .filter(AuditLog.created_at >= cutoff)
        .group_by(AuditLog.outcome)
        .all()
    )
    by_outcome = {outcome or "unknown": count for outcome, count in outcome_rows}

    top_event_rows = (
        db.session.query(AuditLog.event_type, func.count(AuditLog.id).label("cnt"))
        .filter(AuditLog.created_at >= cutoff)
        .group_by(AuditLog.event_type)
        .order_by(func.count(AuditLog.id).desc())
        .limit(10)
        .all()
    )
    top_events = [{"event_type": ev, "count": cnt} for ev, cnt in top_event_rows]

    top_actor_rows = (
        db.session.query(AuditLog.actor_email, func.count(AuditLog.id).label("cnt"))
        .filter(AuditLog.created_at >= cutoff, AuditLog.actor_email.isnot(None))
        .group_by(AuditLog.actor_email)
        .order_by(func.count(AuditLog.id).desc())
        .limit(10)
        .all()
    )
    top_actors = [{"actor_email": email, "count": cnt} for email, cnt in top_actor_rows]

    return success_response(
        data={
            "window_hours": hours,
            "total_events": total_events,
            "failure_events": by_outcome.get("failure", 0) + by_outcome.get("denied", 0),
            "by_outcome": by_outcome,
            "top_event_types": top_events,
            "top_actors": top_actors,
        },
        status_code=200,
    )


@audit_bp.get("/logs")
@require_permissions("audit:read")
def list_audit_logs():
    """Return paginated security audit events with optional event_type filter."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    event_type = request.args.get("event_type", type=str)

    query = AuditLog.query
    if event_type:
        query = query.filter(AuditLog.event_type == event_type)

    pagination = query.order_by(AuditLog.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return success_response(
        data={"logs": [_serialize_audit(entry) for entry in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@audit_bp.get("/logs/export")
@require_permissions("audit:read")
def export_audit_logs():
    """Export filtered security audit logs as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    event_type = request.args.get("event_type", type=str)
    query = AuditLog.query
    if event_type:
        query = query.filter(AuditLog.event_type == event_type)

    entries = query.order_by(AuditLog.id.desc()).limit(limit).all()
    serialized = [_serialize_audit(entry) for entry in entries]

    record_audit_event(
        event_type="audit.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="audit_log",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"logs": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=audit-logs.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "created_at",
            "event_type",
            "outcome",
            "actor_email",
            "actor_ip",
            "resource_type",
            "resource_id",
        ]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("created_at")),
                _safe_csv_cell(item.get("event_type")),
                _safe_csv_cell(item.get("outcome")),
                _safe_csv_cell(item.get("actor_email")),
                _safe_csv_cell(item.get("actor_ip")),
                _safe_csv_cell(item.get("resource_type")),
                _safe_csv_cell(item.get("resource_id")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=audit-logs.csv"},
    )
