"""Alert management, triage, assignment, notes, and history REST API endpoints."""

import csv
import io
import json

from flask import Blueprint, Response, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.detection import Alert, AlertHistory, AlertNote
from app.models.logs import LogSource
from app.models.user import User
from app.schemas.detection import (
    AssignAlertSchema,
    CreateAlertNoteSchema,
    UpdateAlertStatusSchema,
)
from app.services.alert_service import (
    add_alert_note,
    assign_alert,
    serialize_alert,
    transition_alert_status,
)
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import get_accessible_source_ids, user_can_access_source
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

alerts_bp = Blueprint("alerts", __name__, url_prefix="/alerts")


def _check_alert_access(alert: Alert):
    source = db.session.get(LogSource, alert.source_id)
    if not source or not user_can_access_source(g.current_user, source, require_write=False):
        return error_response("FORBIDDEN", "Not authorized to access this alert", 403)
    return None


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _build_filtered_alerts_query():
    """Build RBAC-scoped and filter-applied Alert query."""
    query = Alert.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        query = query.filter(Alert.source_id.in_(accessible_ids))

    if severity := request.args.get("severity", type=str):
        query = query.filter(Alert.severity == severity.lower())
    if status := request.args.get("status", type=str):
        query = query.filter(Alert.status == status.lower())
    if category := request.args.get("category", type=str):
        query = query.filter(Alert.category == category)
    if search_q := request.args.get("q", type=str):
        pattern = f"%{search_q.strip()}%"
        query = query.filter((Alert.title.ilike(pattern)) | (Alert.description.ilike(pattern)))

    return query.order_by(Alert.last_seen_at.desc(), Alert.id.desc())


@alerts_bp.get("")
@require_permissions("alerts:read")
def list_alerts():
    """List and filter security alerts scoped to user's accessible sources."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    query = _build_filtered_alerts_query()

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={"alerts": [serialize_alert(a) for a in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@alerts_bp.get("/summary")
@require_permissions("alerts:read")
def alerts_summary():
    """Return RBAC-scoped alert triage queue, deduplication, and breakdown metrics."""
    alerts = _build_filtered_alerts_query().all()

    by_status: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_category: dict[str, int] = {}
    open_alerts = 0
    unassigned_open_alerts = 0
    total_hits = 0

    for item in alerts:
        st = (item.status or "unknown").lower()
        sev = (item.severity or "unknown").lower()
        cat = (item.category or "unknown").lower()
        by_status[st] = by_status.get(st, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_category[cat] = by_category.get(cat, 0) + 1
        total_hits += int(item.hit_count or 1)

        if st not in {"resolved", "false_positive", "closed"}:
            open_alerts += 1
            if item.assigned_to is None:
                unassigned_open_alerts += 1

    return success_response(
        data={
            "total_alerts": len(alerts),
            "open_alerts": open_alerts,
            "unassigned_open_alerts": unassigned_open_alerts,
            "total_hit_count": total_hits,
            "by_status": by_status,
            "by_severity": by_severity,
            "by_category": by_category,
        },
        status_code=200,
    )


@alerts_bp.get("/export")
@require_permissions("alerts:read")
def export_alerts():
    """Export RBAC-scoped filtered security alerts as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    alerts = _build_filtered_alerts_query().limit(limit).all()
    serialized = [serialize_alert(a) for a in alerts]

    record_audit_event(
        event_type="alerts.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="alert",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"alerts": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=security-alerts.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "title",
            "category",
            "severity",
            "status",
            "risk_score",
            "hit_count",
            "last_seen_at",
        ]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("title")),
                _safe_csv_cell(item.get("category")),
                _safe_csv_cell(item.get("severity")),
                _safe_csv_cell(item.get("status")),
                _safe_csv_cell(item.get("risk_score")),
                _safe_csv_cell(item.get("hit_count")),
                _safe_csv_cell(item.get("last_seen_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=security-alerts.csv"},
    )


@alerts_bp.get("/<int:alert_id>")
@require_permissions("alerts:read")
def get_alert_detail(alert_id: int):
    """Retrieve alert details, investigation notes, and immutable history."""
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return error_response("NOT_FOUND", "Alert not found", 404)
    if err := _check_alert_access(alert):
        return err

    notes = AlertNote.query.filter_by(alert_id=alert.id).order_by(AlertNote.id.asc()).all()
    history = AlertHistory.query.filter_by(alert_id=alert.id).order_by(AlertHistory.id.desc()).all()

    return success_response(
        data={
            "alert": serialize_alert(alert),
            "notes": [
                {
                    "id": n.id,
                    "author_id": n.author_id,
                    "author_email": n.author_email,
                    "content": n.content,
                    "created_at": n.created_at.isoformat() if n.created_at else None,
                }
                for n in notes
            ],
            "history": [
                {
                    "id": h.id,
                    "actor_email": h.actor_email,
                    "action": h.action,
                    "from_status": h.from_status,
                    "to_status": h.to_status,
                    "details": h.details_json or {},
                    "created_at": h.created_at.isoformat() if h.created_at else None,
                }
                for h in history
            ],
        },
        status_code=200,
    )


@alerts_bp.patch("/<int:alert_id>/status")
@require_permissions("alerts:triage")
def update_alert_status(alert_id: int):
    """Transition an alert lifecycle status."""
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return error_response("NOT_FOUND", "Alert not found", 404)
    if err := _check_alert_access(alert):
        return err

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateAlertStatusSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    updated = transition_alert_status(
        alert=alert,
        new_status=data["status"],
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resolution_notes=data.get("resolution_notes"),
    )
    return success_response(data={"alert": serialize_alert(updated)}, status_code=200)


@alerts_bp.post("/bulk-status")
@require_permissions("alerts:triage")
def bulk_update_alert_status():
    """Transition lifecycle status for multiple authorized alerts in one request."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)

    raw_ids = payload.get("alert_ids")
    if not isinstance(raw_ids, list) or not raw_ids or len(raw_ids) > 100:
        return error_response(
            "VALIDATION_ERROR",
            "alert_ids must be a non-empty list of at most 100 alert IDs",
            400,
        )
    try:
        alert_ids = list(dict.fromkeys(int(item) for item in raw_ids))
    except (TypeError, ValueError):
        return error_response("VALIDATION_ERROR", "alert_ids must contain integers", 400)

    status_payload = {
        "status": payload.get("status"),
        "resolution_notes": payload.get("resolution_notes"),
    }
    try:
        data = UpdateAlertStatusSchema().load(
            {k: v for k, v in status_payload.items() if v is not None}
        )
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    updated_ids = []
    skipped = []
    for aid in alert_ids:
        alert = db.session.get(Alert, aid)
        if not alert:
            skipped.append({"alert_id": aid, "reason": "not_found"})
            continue
        if _check_alert_access(alert) is not None:
            skipped.append({"alert_id": aid, "reason": "forbidden"})
            continue
        transition_alert_status(
            alert=alert,
            new_status=data["status"],
            actor_id=g.current_user.id,
            actor_email=g.current_user.email,
            resolution_notes=data.get("resolution_notes"),
        )
        updated_ids.append(aid)

    return success_response(
        data={
            "updated_count": len(updated_ids),
            "updated_ids": updated_ids,
            "skipped": skipped,
        },
        status_code=200,
    )


@alerts_bp.patch("/<int:alert_id>/assign")
@require_permissions("alerts:triage")
def assign_alert_endpoint(alert_id: int):
    """Assign an alert to an active platform user."""
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return error_response("NOT_FOUND", "Alert not found", 404)
    if err := _check_alert_access(alert):
        return err

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = AssignAlertSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    assignee_id = data["assigned_to"]
    if assignee_id is not None:
        assignee = db.session.get(User, assignee_id)
        if not assignee or not assignee.is_active:
            return error_response("BAD_REQUEST", "Assignee user not found or inactive", 400)

    updated = assign_alert(
        alert=alert,
        assignee_id=assignee_id,
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
    )
    return success_response(data={"alert": serialize_alert(updated)}, status_code=200)


@alerts_bp.post("/<int:alert_id>/notes")
@require_permissions("alerts:triage")
def create_alert_note(alert_id: int):
    """Add an analyst investigation note to an alert."""
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return error_response("NOT_FOUND", "Alert not found", 404)
    if err := _check_alert_access(alert):
        return err

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateAlertNoteSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    note = add_alert_note(
        alert=alert,
        content=data["content"],
        author_id=g.current_user.id,
        author_email=g.current_user.email,
    )
    return success_response(
        data={
            "note": {
                "id": note.id,
                "author_id": note.author_id,
                "author_email": note.author_email,
                "content": note.content,
                "created_at": note.created_at.isoformat() if note.created_at else None,
            }
        },
        status_code=201,
    )
