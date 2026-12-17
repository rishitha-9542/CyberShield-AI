"""Authorized Log Source CRUD REST API endpoints."""

from flask import Blueprint, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.logs import LogSource
from app.schemas.logs import CreateLogSourceSchema, UpdateLogSourceSchema
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import create_log_source, serialize_log_source
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

sources_bp = Blueprint("sources", __name__, url_prefix="/sources")


@sources_bp.get("")
@require_permissions("sources:read")
def list_sources():
    """List authorized log sources with pagination."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    pagination = LogSource.query.order_by(LogSource.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return success_response(
        data={"sources": [serialize_log_source(s) for s in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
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
    """Retrieve a single log source."""
    source = db.session.get(LogSource, source_id)
    if not source:
        return error_response("NOT_FOUND", "Log source not found", 404)
    return success_response(data={"source": serialize_log_source(source)}, status_code=200)


@sources_bp.patch("/<int:source_id>")
@require_permissions("sources:write")
def update_source(source_id: int):
    """Update a log source's configuration or active state."""
    source = db.session.get(LogSource, source_id)
    if not source:
        return error_response("NOT_FOUND", "Log source not found", 404)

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
    """Deactivate an authorized log source without deleting historical events."""
    source = db.session.get(LogSource, source_id)
    if not source:
        return error_response("NOT_FOUND", "Log source not found", 404)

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
