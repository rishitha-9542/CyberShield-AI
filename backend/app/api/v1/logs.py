"""Log ingestion, file upload, batch tracking, and event explorer API endpoints."""

from datetime import datetime
import os

from flask import Blueprint, g, request
from marshmallow import ValidationError
from sqlalchemy import func

from app.extensions import db
from app.models.logs import IngestionBatch, LogSource, ParsingError, SecurityEvent
from app.schemas.logs import LogIngestSchema
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import (
    create_ingestion_batch,
    parse_uploaded_file_records,
    sanitize_upload_filename,
    serialize_batch,
    serialize_security_event,
)
from app.tasks.ingestion_tasks import dispatch_ingestion_batch
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response
from app.utils.security import hash_token

logs_bp = Blueprint("logs", __name__, url_prefix="/logs")


def _authorize_user_for_source(source: LogSource) -> bool:
    """Verify the authenticated user's roles permit ingestion to this source."""
    user_roles = set(g.current_user.get_role_names())
    if "admin" in user_roles:
        return True
    allowed = set(source.allowed_roles or [])
    return bool(user_roles.intersection(allowed))


@logs_bp.post("/ingest")
def ingest_logs():
    """
    Ingest a batch of logs via X-Source-Key or authenticated JWT (logs:ingest).

    Never trusts client-supplied source_id when X-Source-Key is used.
    """
    source_key = request.headers.get("X-Source-Key", "").strip()
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)

    try:
        data = LogIngestSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    submitted_by = None
    actor_email = None
    if source_key:
        source = LogSource.query.filter_by(ingest_key_hash=hash_token(source_key)).first()
        if not source:
            return error_response("UNAUTHORIZED", "Invalid source ingestion key", 401)
    else:
        # Enforce JWT + logs:ingest permission
        from app.utils.auth_decorators import require_permissions as _rp

        @_rp("logs:ingest")
        def _check_auth():
            return None

        auth_err = _check_auth()
        if auth_err is not None:
            return auth_err

        if not data.get("source_id"):
            return error_response("VALIDATION_ERROR", "source_id is required", 400)
        source = db.session.get(LogSource, data["source_id"])
        if not source:
            return error_response("NOT_FOUND", "Log source not found", 404)
        if not _authorize_user_for_source(source):
            return error_response("FORBIDDEN", "Not authorized for this log source", 403)
        submitted_by = g.current_user.id
        actor_email = g.current_user.email

    batch, is_dup, err_tuple = create_ingestion_batch(
        source=source,
        records=data["events"],
        ingest_mode=data["ingest_mode"],
        submitted_by=submitted_by,
        idempotency_key=data.get("idempotency_key"),
    )
    if err_tuple:
        code, msg, status = err_tuple
        return error_response(code, msg, status)

    if not is_dup:
        dispatch_ingestion_batch(batch.id)
        record_audit_event(
            event_type="logs.ingested",
            outcome="success",
            actor_id=submitted_by,
            actor_email=actor_email,
            resource_type="ingestion_batch",
            resource_id=batch.id,
            details={"source_id": source.id, "total_records": batch.total_records},
        )

    db.session.refresh(batch)
    return success_response(
        data={"batch": serialize_batch(batch), "idempotent_replay": is_dup},
        status_code=200 if is_dup else 202,
    )


@logs_bp.post("/upload")
@require_permissions("logs:ingest")
def upload_log_file():
    """Upload a log file safely (no execution, path-traversal protected)."""
    source_id = request.form.get("source_id", type=int)
    if not source_id:
        return error_response("VALIDATION_ERROR", "source_id is required", 400)

    source = db.session.get(LogSource, source_id)
    if not source:
        return error_response("NOT_FOUND", "Log source not found", 404)
    if not _authorize_user_for_source(source):
        return error_response("FORBIDDEN", "Not authorized for this log source", 403)

    if "file" not in request.files:
        return error_response("VALIDATION_ERROR", "Log file ('file') is required", 400)

    uploaded = request.files["file"]
    safe_name, name_err = sanitize_upload_filename(uploaded.filename or "")
    if name_err or not safe_name:
        return error_response("INVALID_FILENAME", name_err or "Invalid filename", 400)

    _, ext = os.path.splitext(safe_name.lower())
    raw_bytes = uploaded.read()
    records, parse_err = parse_uploaded_file_records(raw_bytes, ext)
    if parse_err or not records:
        return error_response("INVALID_FILE_CONTENT", parse_err or "Invalid file", 400)

    idempotency_key = request.form.get("idempotency_key", type=str)
    batch, is_dup, err_tuple = create_ingestion_batch(
        source=source,
        records=records,
        ingest_mode="file_upload",
        submitted_by=g.current_user.id,
        idempotency_key=idempotency_key,
        original_filename=safe_name,
    )
    if err_tuple:
        code, msg, status = err_tuple
        return error_response(code, msg, status)

    if not is_dup:
        dispatch_ingestion_batch(batch.id)
        record_audit_event(
            event_type="logs.file_uploaded",
            outcome="success",
            actor_id=g.current_user.id,
            actor_email=g.current_user.email,
            resource_type="ingestion_batch",
            resource_id=batch.id,
            details={"filename": safe_name, "total_records": batch.total_records},
        )

    db.session.refresh(batch)
    return success_response(
        data={"batch": serialize_batch(batch), "idempotent_replay": is_dup},
        status_code=200 if is_dup else 202,
    )


@logs_bp.get("/batches")
@require_permissions("logs:read")
def list_batches():
    """List ingestion batches with optional source_id or status filters."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    source_id = request.args.get("source_id", type=int)
    status = request.args.get("status", type=str)

    query = IngestionBatch.query
    if source_id:
        query = query.filter(IngestionBatch.source_id == source_id)
    if status:
        query = query.filter(IngestionBatch.status == status)

    pagination = query.order_by(IngestionBatch.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return success_response(
        data={"batches": [serialize_batch(b) for b in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@logs_bp.get("/batches/<int:batch_id>")
@require_permissions("logs:read")
def get_batch(batch_id: int):
    """Retrieve a single ingestion batch status."""
    batch = db.session.get(IngestionBatch, batch_id)
    if not batch:
        return error_response("NOT_FOUND", "Ingestion batch not found", 404)
    return success_response(data={"batch": serialize_batch(batch)}, status_code=200)


@logs_bp.post("/batches/<int:batch_id>/retry")
@require_permissions("logs:ingest")
def retry_batch(batch_id: int):
    """Retry processing for a failed or pending ingestion batch."""
    batch = db.session.get(IngestionBatch, batch_id)
    if not batch:
        return error_response("NOT_FOUND", "Ingestion batch not found", 404)
    dispatch_ingestion_batch(batch.id)
    db.session.refresh(batch)
    return success_response(data={"batch": serialize_batch(batch)}, status_code=200)


@logs_bp.get("/batches/<int:batch_id>/errors")
@require_permissions("logs:read")
def list_batch_errors(batch_id: int):
    """Inspect parsing errors recorded for an ingestion batch."""
    batch = db.session.get(IngestionBatch, batch_id)
    if not batch:
        return error_response("NOT_FOUND", "Ingestion batch not found", 404)

    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    pagination = (
        ParsingError.query.filter_by(batch_id=batch_id)
        .order_by(ParsingError.record_index.asc())
        .paginate(page=page, per_page=per_page, error_out=False)
    )
    errors = [
        {
            "id": e.id,
            "batch_id": e.batch_id,
            "source_id": e.source_id,
            "record_index": e.record_index,
            "parser_name": e.parser_name,
            "error_code": e.error_code,
            "error_message": e.error_message,
            "raw_record": e.raw_record,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in pagination.items
    ]
    return success_response(
        data={"errors": errors},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@logs_bp.get("/stats")
@require_permissions("logs:read")
def ingestion_stats():
    """Return aggregated ingestion, severity, and source statistics."""
    total_events = db.session.query(func.count(SecurityEvent.id)).scalar() or 0
    total_batches = db.session.query(func.count(IngestionBatch.id)).scalar() or 0
    total_errors = db.session.query(func.count(ParsingError.id)).scalar() or 0
    active_sources = (
        db.session.query(func.count(LogSource.id)).filter(LogSource.is_active.is_(True)).scalar()
        or 0
    )

    sev_rows = (
        db.session.query(SecurityEvent.severity, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.severity)
        .all()
    )
    by_severity = {sev: count for sev, count in sev_rows}

    cat_rows = (
        db.session.query(SecurityEvent.event_category, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.event_category)
        .all()
    )
    by_category = {cat: count for cat, count in cat_rows}

    return success_response(
        data={
            "total_events": total_events,
            "total_batches": total_batches,
            "total_parsing_errors": total_errors,
            "active_sources": active_sources,
            "by_severity": by_severity,
            "by_category": by_category,
        },
        status_code=200,
    )


@logs_bp.get("")
@require_permissions("logs:read")
def list_events():
    """Search, filter, and paginate normalized security events."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))

    query = SecurityEvent.query
    if source_id := request.args.get("source_id", type=int):
        query = query.filter(SecurityEvent.source_id == source_id)
    if severity := request.args.get("severity", type=str):
        query = query.filter(SecurityEvent.severity == severity.lower())
    if category := request.args.get("category", type=str):
        query = query.filter(SecurityEvent.event_category == category)
    if hostname := request.args.get("hostname", type=str):
        query = query.filter(SecurityEvent.hostname == hostname)
    if source_ip := request.args.get("source_ip", type=str):
        query = query.filter(SecurityEvent.source_ip == source_ip)
    if username := request.args.get("username", type=str):
        query = query.filter(SecurityEvent.username == username)
    if search_q := request.args.get("q", type=str):
        pattern = f"%{search_q.strip()}%"
        query = query.filter(
            (SecurityEvent.raw_event.ilike(pattern))
            | (SecurityEvent.event_action.ilike(pattern))
            | (SecurityEvent.hostname.ilike(pattern))
        )
    if start_raw := request.args.get("start_time", type=str):
        try:
            start_dt = datetime.fromisoformat(start_raw.replace("Z", "+00:00"))
            query = query.filter(SecurityEvent.event_timestamp >= start_dt)
        except ValueError:
            return error_response("VALIDATION_ERROR", "Invalid start_time ISO format", 400)
    if end_raw := request.args.get("end_time", type=str):
        try:
            end_dt = datetime.fromisoformat(end_raw.replace("Z", "+00:00"))
            query = query.filter(SecurityEvent.event_timestamp <= end_dt)
        except ValueError:
            return error_response("VALIDATION_ERROR", "Invalid end_time ISO format", 400)

    pagination = query.order_by(
        SecurityEvent.event_timestamp.desc(), SecurityEvent.id.desc()
    ).paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={"events": [serialize_security_event(ev) for ev in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@logs_bp.get("/<int:event_id>")
@require_permissions("logs:read")
def get_event_detail(event_id: int):
    """Retrieve full details for a single normalized security event."""
    event = db.session.get(SecurityEvent, event_id)
    if not event:
        return error_response("NOT_FOUND", "Security event not found", 404)
    return success_response(data={"event": serialize_security_event(event)}, status_code=200)
