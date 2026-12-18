"""Authorized Log Source CRUD REST API endpoints."""

import csv
from datetime import datetime, timedelta, timezone
import io
import json

from flask import Blueprint, Response, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.logs import LogSource
from app.schemas.logs import CreateLogSourceSchema, UpdateLogSourceSchema
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import (
    create_log_source,
    get_accessible_source_ids,
    serialize_log_source,
    user_can_access_source,
)
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

sources_bp = Blueprint("sources", __name__, url_prefix="/sources")


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _build_accessible_sources_query():
    """Build RBAC-scoped LogSource query."""
    query = LogSource.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        query = query.filter(LogSource.id.in_(accessible_ids))
    return query.order_by(LogSource.id.desc())


@sources_bp.get("")
@require_permissions("sources:read")
def list_sources():
    """List authorized log sources visible to the current user."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    query = _build_accessible_sources_query()
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={"sources": [serialize_log_source(s) for s in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@sources_bp.get("/summary")
@require_permissions("sources:read")
def sources_summary():
    """Return RBAC-scoped log source inventory, connection status, and staleness summary."""
    stale_hours = request.args.get("stale_hours", 24, type=int)
    if stale_hours is None or stale_hours < 1 or stale_hours > 720:
        return error_response("VALIDATION_ERROR", "stale_hours must be between 1 and 720", 400)

    sources = _build_accessible_sources_query().all()
    cutoff = datetime.now(timezone.utc) - timedelta(hours=stale_hours)

    active_sources = 0
    stale_sources = 0
    never_seen_sources = 0
    by_source_type: dict[str, int] = {}
    by_connection_status: dict[str, int] = {}

    for src in sources:
        if src.is_active:
            active_sources += 1
        stype = (src.source_type or "unknown").lower()
        cstatus = (src.connection_status or "unknown").lower()
        by_source_type[stype] = by_source_type.get(stype, 0) + 1
        by_connection_status[cstatus] = by_connection_status.get(cstatus, 0) + 1

        if src.last_seen_at is None:
            never_seen_sources += 1
        else:
            seen_utc = (
                src.last_seen_at
                if src.last_seen_at.tzinfo is not None
                else src.last_seen_at.replace(tzinfo=timezone.utc)
            )
            if src.is_active and seen_utc < cutoff:
                stale_sources += 1

    return success_response(
        data={
            "stale_hours": stale_hours,
            "total_sources": len(sources),
            "active_sources": active_sources,
            "inactive_sources": len(sources) - active_sources,
            "stale_sources": stale_sources,
            "never_seen_sources": never_seen_sources,
            "by_source_type": by_source_type,
            "by_connection_status": by_connection_status,
        },
        status_code=200,
    )


@sources_bp.get("/export")
@require_permissions("sources:read")
def export_sources():
    """Export authorized log sources (secrets redacted) as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    sources = _build_accessible_sources_query().limit(limit).all()
    serialized = [serialize_log_source(s) for s in sources]

    record_audit_event(
        event_type="sources.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="log_source",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"sources": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=log-sources.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "name", "source_type", "parser_type", "is_active", "health_status", "last_seen_at"]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("name")),
                _safe_csv_cell(item.get("source_type")),
                _safe_csv_cell(item.get("parser_type")),
                _safe_csv_cell(item.get("is_active")),
                _safe_csv_cell(item.get("health_status")),
                _safe_csv_cell(item.get("last_seen_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=log-sources.csv"},
    )


@sources_bp.post("")
@require_permissions("sources:write")
def create_source():
    """Create a new authorized log source."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateLogSourceSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    result, err_msg = create_log_source(
        data=data,
        owner_id=g.current_user.id,
        actor_email=g.current_user.email,
    )
    if err_msg:
        return error_response("CONFLICT", err_msg, 409)
    return success_response(data={"source": result}, status_code=201)


@sources_bp.get("/<int:source_id>")
@require_permissions("sources:read")
def get_source(source_id: int):
    """Retrieve a single log source if authorized."""
    source = db.session.get(LogSource, source_id)
    if not source:
        return error_response("NOT_FOUND", "Log source not found", 404)
    if not user_can_access_source(g.current_user, source, require_write=False):
        return error_response("FORBIDDEN", "Not authorized to access this log source", 403)
    return success_response(data={"source": serialize_log_source(source)}, status_code=200)


@sources_bp.patch("/<int:source_id>")
@require_permissions("sources:write")
def update_source(source_id: int):
    """Update a log source's configuration or active state if owner or admin."""
    source = db.session.get(LogSource, source_id)
    if not source:
        return error_response("NOT_FOUND", "Log source not found", 404)
    if not user_can_access_source(g.current_user, source, require_write=True):
        return error_response("FORBIDDEN", "Not authorized to modify this log source", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateLogSourceSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    if data.get("description") is not None:
        source.description = data["description"].strip()
    if data.get("parser_type") is not None:
        source.parser_type = data["parser_type"]
    if data.get("is_active") is not None:
        source.is_active = data["is_active"]
        if not source.is_active:
            source.connection_status = "inactive"
    if data.get("connection_status") is not None:
        source.connection_status = data["connection_status"]
    if data.get("config_json") is not None:
        source.config_json = data["config_json"]

    db.session.commit()
    record_audit_event(
        event_type="source.updated",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="log_source",
        resource_id=source.id,
        details={"is_active": source.is_active, "parser_type": source.parser_type},
    )
    return success_response(data={"source": serialize_log_source(source)}, status_code=200)


@sources_bp.delete("/<int:source_id>")
@require_permissions("sources:write")
def deactivate_source(source_id: int):
    """Deactivate an authorized log source if owner or admin."""
    source = db.session.get(LogSource, source_id)
    if not source:
        return error_response("NOT_FOUND", "Log source not found", 404)
    if not user_can_access_source(g.current_user, source, require_write=True):
        return error_response("FORBIDDEN", "Not authorized to deactivate this log source", 403)

    source.is_active = False
    source.connection_status = "inactive"
    db.session.commit()

    record_audit_event(
        event_type="source.deactivated",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="log_source",
        resource_id=source.id,
    )
    return success_response(data={"source": serialize_log_source(source)}, status_code=200)
