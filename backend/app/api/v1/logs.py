"""Log ingestion, file upload, batch tracking, and event explorer API endpoints."""

import csv
from datetime import datetime
import io
import json
import os

from flask import Blueprint, Response, g, request
from marshmallow import ValidationError
from sqlalchemy import func

from app.extensions import db
from app.models.logs import IngestionBatch, LogSource, ParsingError, SecurityEvent
from app.schemas.logs import LogIngestSchema
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import (
    create_ingestion_batch,
    get_accessible_source_ids,
    parse_uploaded_file_records,
    sanitize_upload_filename,
    serialize_batch,
    serialize_security_event,
    user_can_access_source,
)
from app.tasks.ingestion_tasks import dispatch_ingestion_batch
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response
from app.utils.security import hash_token

logs_bp = Blueprint("logs", __name__, url_prefix="/logs")


def _authorize_user_for_source(source: LogSource) -> bool:
    """Verify the authenticated user is permitted to access/ingest for this source."""
    return user_can_access_source(g.current_user, source, require_write=False)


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


def _build_filtered_batches_query():
    """Build RBAC-scoped and filter-applied IngestionBatch query."""
    source_id = request.args.get("source_id", type=int)
    status = request.args.get("status", type=str)

    query = IngestionBatch.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        query = query.filter(IngestionBatch.source_id.in_(accessible_ids))
    if source_id:
        if accessible_ids is not None and source_id not in accessible_ids:
            return None, error_response("FORBIDDEN", "Not authorized for this log source", 403)
        query = query.filter(IngestionBatch.source_id == source_id)
    if status:
        query = query.filter(IngestionBatch.status == status)
    return query.order_by(IngestionBatch.id.desc()), None


@logs_bp.get("/batches")
@require_permissions("logs:read")
def list_batches():
    """List ingestion batches with optional source_id or status filters."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))

    query, err = _build_filtered_batches_query()
    if err is not None:
        return err

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={"batches": [serialize_batch(b) for b in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@logs_bp.get("/batches/export")
@require_permissions("logs:read")
def export_batches():
    """Export authorized ingestion batches as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    query, err = _build_filtered_batches_query()
    if err is not None:
        return err

    batches = query.limit(limit).all()
    serialized = [serialize_batch(b) for b in batches]

    record_audit_event(
        event_type="logs.batches.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="ingestion_batch",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"batches": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=ingestion-batches.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "batch_uuid",
            "source_id",
            "ingest_mode",
            "status",
            "total_records",
            "parsed_records",
            "failed_records",
            "created_at",
        ]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("batch_uuid")),
                _safe_csv_cell(item.get("source_id")),
                _safe_csv_cell(item.get("ingest_mode")),
                _safe_csv_cell(item.get("status")),
                _safe_csv_cell(item.get("total_records")),
                _safe_csv_cell(item.get("parsed_records")),
                _safe_csv_cell(item.get("failed_records")),
                _safe_csv_cell(item.get("created_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=ingestion-batches.csv"},
    )


@logs_bp.get("/batches/<int:batch_id>")
@require_permissions("logs:read")
def get_batch(batch_id: int):
    """Retrieve a single ingestion batch status if authorized."""
    batch = db.session.get(IngestionBatch, batch_id)
    if not batch:
        return error_response("NOT_FOUND", "Ingestion batch not found", 404)
    source = db.session.get(LogSource, batch.source_id)
    if not source or not _authorize_user_for_source(source):
        return error_response("FORBIDDEN", "Not authorized to access this batch", 403)
    return success_response(data={"batch": serialize_batch(batch)}, status_code=200)


@logs_bp.post("/batches/<int:batch_id>/retry")
@require_permissions("logs:ingest")
def retry_batch(batch_id: int):
    """Retry processing for a failed or pending ingestion batch if authorized."""
    batch = db.session.get(IngestionBatch, batch_id)
    if not batch:
        return error_response("NOT_FOUND", "Ingestion batch not found", 404)
    source = db.session.get(LogSource, batch.source_id)
    if not source or not _authorize_user_for_source(source):
        return error_response("FORBIDDEN", "Not authorized to retry this batch", 403)
    dispatch_ingestion_batch(batch.id)
    db.session.refresh(batch)
    return success_response(data={"batch": serialize_batch(batch)}, status_code=200)


@logs_bp.get("/batches/<int:batch_id>/errors")
@require_permissions("logs:read")
def list_batch_errors(batch_id: int):
    """Inspect parsing errors recorded for an authorized ingestion batch."""
    batch = db.session.get(IngestionBatch, batch_id)
    if not batch:
        return error_response("NOT_FOUND", "Ingestion batch not found", 404)
    source = db.session.get(LogSource, batch.source_id)
    if not source or not _authorize_user_for_source(source):
        return error_response("FORBIDDEN", "Not authorized to inspect this batch", 403)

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
    """Return aggregated ingestion, severity, and source statistics scoped to user access."""
    accessible_ids = get_accessible_source_ids(g.current_user)

    ev_q = db.session.query(func.count(SecurityEvent.id))
    batch_q = db.session.query(func.count(IngestionBatch.id))
    err_q = db.session.query(func.count(ParsingError.id))
    src_q = db.session.query(func.count(LogSource.id)).filter(LogSource.is_active.is_(True))
    sev_q = db.session.query(SecurityEvent.severity, func.count(SecurityEvent.id))
    cat_q = db.session.query(SecurityEvent.event_category, func.count(SecurityEvent.id))

    if accessible_ids is not None:
        ev_q = ev_q.filter(SecurityEvent.source_id.in_(accessible_ids))
        batch_q = batch_q.filter(IngestionBatch.source_id.in_(accessible_ids))
        err_q = err_q.filter(ParsingError.source_id.in_(accessible_ids))
        src_q = src_q.filter(LogSource.id.in_(accessible_ids))
        sev_q = sev_q.filter(SecurityEvent.source_id.in_(accessible_ids))
        cat_q = cat_q.filter(SecurityEvent.source_id.in_(accessible_ids))

    total_events = ev_q.scalar() or 0
    total_batches = batch_q.scalar() or 0
    total_errors = err_q.scalar() or 0
    active_sources = src_q.scalar() or 0

    sev_rows = sev_q.group_by(SecurityEvent.severity).all()
    by_severity = {sev: count for sev, count in sev_rows}

    cat_rows = cat_q.group_by(SecurityEvent.event_category).all()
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


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _build_filtered_events_query():
    """Build RBAC-scoped and filter-applied SecurityEvent query from request args."""
    query = SecurityEvent.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        query = query.filter(SecurityEvent.source_id.in_(accessible_ids))
    if source_id := request.args.get("source_id", type=int):
        if accessible_ids is not None and source_id not in accessible_ids:
            return None, error_response("FORBIDDEN", "Not authorized for this log source", 403)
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
            return None, error_response("VALIDATION_ERROR", "Invalid start_time ISO format", 400)
    if end_raw := request.args.get("end_time", type=str):
        try:
            end_dt = datetime.fromisoformat(end_raw.replace("Z", "+00:00"))
            query = query.filter(SecurityEvent.event_timestamp <= end_dt)
        except ValueError:
            return None, error_response("VALIDATION_ERROR", "Invalid end_time ISO format", 400)
    return query.order_by(SecurityEvent.event_timestamp.desc(), SecurityEvent.id.desc()), None


@logs_bp.get("")
@require_permissions("logs:read")
def list_events():
    """Search, filter, and paginate normalized security events."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))

    query, err = _build_filtered_events_query()
    if err is not None:
        return err

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={"events": [serialize_security_event(ev) for ev in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@logs_bp.get("/export")
@require_permissions("logs:read")
def export_events():
    """Export RBAC-scoped filtered normalized security events as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    query, err = _build_filtered_events_query()
    if err is not None:
        return err

    events = query.limit(limit).all()
    serialized = [serialize_security_event(ev) for ev in events]

    record_audit_event(
        event_type="logs.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="security_event",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"events": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=security-events.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "event_uuid",
            "event_timestamp",
            "source_id",
            "hostname",
            "source_ip",
            "destination_ip",
            "username",
            "event_category",
            "event_action",
            "severity",
            "protocol",
        ]
    )
    for ev in serialized:
        writer.writerow(
            [
                _safe_csv_cell(ev.get("id")),
                _safe_csv_cell(ev.get("event_uuid")),
                _safe_csv_cell(ev.get("event_timestamp")),
                _safe_csv_cell(ev.get("source_id")),
                _safe_csv_cell(ev.get("hostname")),
                _safe_csv_cell(ev.get("source_ip")),
                _safe_csv_cell(ev.get("destination_ip")),
                _safe_csv_cell(ev.get("username")),
                _safe_csv_cell(ev.get("event_category")),
                _safe_csv_cell(ev.get("event_action")),
                _safe_csv_cell(ev.get("severity")),
                _safe_csv_cell(ev.get("protocol")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=security-events.csv"},
    )


@logs_bp.get("/<int:event_id>")
@require_permissions("logs:read")
def get_event_detail(event_id: int):
    """Retrieve full details for a single normalized security event if authorized."""
    event = db.session.get(SecurityEvent, event_id)
    if not event:
        return error_response("NOT_FOUND", "Security event not found", 404)
    source = db.session.get(LogSource, event.source_id)
    if not source or not _authorize_user_for_source(source):
        return error_response("FORBIDDEN", "Not authorized to access this security event", 403)
    return success_response(data={"event": serialize_security_event(event)}, status_code=200)
