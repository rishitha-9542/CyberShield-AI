"""Security Incident management REST API endpoints."""

import csv
from datetime import datetime, timezone
import io
import json
from flask import Blueprint, Response, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.detection import Alert
from app.models.logs import LogSource
from app.models.soc import (
    IncidentActivity,
    IncidentAlert,
    IncidentAssignmentHistory,
    SecurityIncident,
)
from app.models.user import User
from app.schemas.soc import (
    AssignUserSchema,
    CreateIncidentSchema,
    LinkAlertsSchema,
    TextNoteSchema,
    UpdateIncidentSchema,
    UpdateIncidentStatusSchema,
)
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import get_accessible_source_ids, user_can_access_source
from app.services.soc_service import (
    create_incident,
    get_soc_operations_overview,
    serialize_incident,
    transition_incident_status,
    user_can_access_incident,
)
from app.tasks.notification_tasks import dispatch_notification
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

incidents_bp = Blueprint("incidents", __name__, url_prefix="/incidents")


@incidents_bp.get("/overview")
@require_permissions("incidents:read")
def soc_overview():
    """Return SOC Operations Dashboard summary metrics."""
    return success_response(data=get_soc_operations_overview(g.current_user), status_code=200)


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _build_filtered_incidents_query():
    """Build RBAC-scoped and filter-applied SecurityIncident query."""
    query = SecurityIncident.query
    accessible_sources = get_accessible_source_ids(g.current_user)
    if accessible_sources is not None:
        query = query.filter(
            (SecurityIncident.source_id.in_(accessible_sources))
            | (SecurityIncident.source_id.is_(None))
            | (SecurityIncident.created_by == g.current_user.id)
            | (SecurityIncident.assigned_to == g.current_user.id)
        )

    if status := request.args.get("status", type=str):
        query = query.filter(SecurityIncident.status == status.lower())
    if severity := request.args.get("severity", type=str):
        query = query.filter(SecurityIncident.severity == severity.lower())
    if priority := request.args.get("priority", type=str):
        query = query.filter(SecurityIncident.priority == priority.lower())
    if search_q := request.args.get("q", type=str):
        pattern = f"%{search_q.strip()}%"
        query = query.filter(
            (SecurityIncident.title.ilike(pattern)) | (SecurityIncident.incident_ref.ilike(pattern))
        )
    return query.order_by(SecurityIncident.id.desc())


@incidents_bp.get("")
@require_permissions("incidents:read")
def list_incidents():
    """List security incidents with filtering, search, and pagination."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    query = _build_filtered_incidents_query()

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={"incidents": [serialize_incident(i) for i in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@incidents_bp.get("/export")
@require_permissions("incidents:read")
def export_incidents():
    """Export RBAC-scoped filtered security incidents as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    incidents = _build_filtered_incidents_query().limit(limit).all()
    serialized = [serialize_incident(i) for i in incidents]

    record_audit_event(
        event_type="incidents.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="security_incident",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"incidents": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=security-incidents.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "incident_ref",
            "title",
            "category",
            "severity",
            "priority",
            "status",
            "assigned_to",
            "created_at",
        ]
    )
    for inc in serialized:
        writer.writerow(
            [
                _safe_csv_cell(inc.get("id")),
                _safe_csv_cell(inc.get("incident_ref")),
                _safe_csv_cell(inc.get("title")),
                _safe_csv_cell(inc.get("category")),
                _safe_csv_cell(inc.get("severity")),
                _safe_csv_cell(inc.get("priority")),
                _safe_csv_cell(inc.get("status")),
                _safe_csv_cell(inc.get("assigned_to")),
                _safe_csv_cell(inc.get("created_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=security-incidents.csv"},
    )


@incidents_bp.get("/summary")
@require_permissions("incidents:read")
def incidents_summary():
    """Return RBAC-scoped incident response metrics and status/severity breakdowns."""
    incidents = _build_filtered_incidents_query().all()

    by_status: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_priority: dict[str, int] = {}
    open_incidents = 0
    unassigned_open_incidents = 0

    for inc in incidents:
        status_key = (inc.status or "unknown").lower()
        severity_key = (inc.severity or "unknown").lower()
        priority_key = (inc.priority or "unknown").lower()

        by_status[status_key] = by_status.get(status_key, 0) + 1
        by_severity[severity_key] = by_severity.get(severity_key, 0) + 1
        by_priority[priority_key] = by_priority.get(priority_key, 0) + 1

        if status_key not in {"resolved", "closed"}:
            open_incidents += 1
            if inc.assigned_to is None:
                unassigned_open_incidents += 1

    return success_response(
        data={
            "total_incidents": len(incidents),
            "open_incidents": open_incidents,
            "unassigned_open_incidents": unassigned_open_incidents,
            "by_status": by_status,
            "by_severity": by_severity,
            "by_priority": by_priority,
        },
        status_code=200,
    )


@incidents_bp.post("")
@require_permissions("incidents:write")
def create_incident_endpoint():
    """Create a security incident from alerts or manually."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateIncidentSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    incident, err_tuple = create_incident(data, g.current_user)
    if err_tuple:
        code, msg, status = err_tuple
        return error_response(code, msg, status)
    return success_response(data={"incident": serialize_incident(incident)}, status_code=201)


@incidents_bp.get("/<int:incident_id>")
@require_permissions("incidents:read")
def get_incident(incident_id: int):
    """Retrieve full incident details if authorized."""
    incident = db.session.get(SecurityIncident, incident_id)
    if not incident:
        return error_response("NOT_FOUND", "Incident not found", 404)
    if not user_can_access_incident(g.current_user, incident):
        return error_response("FORBIDDEN", "Not authorized to access this incident", 403)
    return success_response(data={"incident": serialize_incident(incident)}, status_code=200)


@incidents_bp.patch("/<int:incident_id>")
@require_permissions("incidents:write")
def update_incident(incident_id: int):
    """Update incident metadata, root cause, or resolution summary."""
    incident = db.session.get(SecurityIncident, incident_id)
    if not incident:
        return error_response("NOT_FOUND", "Incident not found", 404)
    if not user_can_access_incident(g.current_user, incident):
        return error_response("FORBIDDEN", "Not authorized to modify this incident", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateIncidentSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    for field in (
        "title",
        "description",
        "category",
        "classification",
        "root_cause",
        "resolution_summary",
    ):
        if data.get(field) is not None:
            setattr(incident, field, data[field].strip())
    for field in ("severity", "priority"):
        if data.get(field) is not None:
            setattr(incident, field, data[field])

    db.session.add(
        IncidentActivity(
            incident_id=incident.id,
            actor_id=g.current_user.id,
            actor_email=g.current_user.email,
            activity_type="updated",
            details_json={"fields": list(data.keys())},
        )
    )
    db.session.commit()
    return success_response(data={"incident": serialize_incident(incident)}, status_code=200)


@incidents_bp.patch("/<int:incident_id>/status")
@require_permissions("incidents:write")
def update_incident_status(incident_id: int):
    """Transition incident lifecycle status."""
    incident = db.session.get(SecurityIncident, incident_id)
    if not incident:
        return error_response("NOT_FOUND", "Incident not found", 404)
    if not user_can_access_incident(g.current_user, incident):
        return error_response("FORBIDDEN", "Not authorized to modify this incident", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateIncidentStatusSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    updated = transition_incident_status(
        incident=incident,
        new_status=data["status"],
        actor=g.current_user,
        root_cause=data.get("root_cause"),
        resolution_summary=data.get("resolution_summary"),
    )
    return success_response(data={"incident": serialize_incident(updated)}, status_code=200)


@incidents_bp.patch("/<int:incident_id>/assign")
@require_permissions("incidents:write")
def assign_incident(incident_id: int):
    """Assign or reassign an incident and preserve assignment history."""
    incident = db.session.get(SecurityIncident, incident_id)
    if not incident:
        return error_response("NOT_FOUND", "Incident not found", 404)
    if not user_can_access_incident(g.current_user, incident):
        return error_response("FORBIDDEN", "Not authorized to assign this incident", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = AssignUserSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    assignee_id = data["assigned_to"]
    if assignee_id is not None:
        assignee = db.session.get(User, assignee_id)
        if not assignee or not assignee.is_active:
            return error_response("BAD_REQUEST", "Assignee user not found or inactive", 400)

    prev = incident.assigned_to
    incident.assigned_to = assignee_id
    db.session.add(
        IncidentAssignmentHistory(
            incident_id=incident.id,
            previous_assignee_id=prev,
            new_assignee_id=assignee_id,
            assigned_by_id=g.current_user.id,
            assigned_by_email=g.current_user.email,
        )
    )
    db.session.add(
        IncidentActivity(
            incident_id=incident.id,
            actor_id=g.current_user.id,
            actor_email=g.current_user.email,
            activity_type="assigned",
            details_json={"previous_assignee_id": prev, "new_assignee_id": assignee_id},
        )
    )
    db.session.commit()

    record_audit_event(
        event_type="incident.assigned",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="security_incident",
        resource_id=incident.id,
        details={"assigned_to": assignee_id},
    )
    if assignee_id is not None:
        now_ts = int(datetime.now(timezone.utc).timestamp())
        dispatch_notification(
            user_id=assignee_id,
            event_type="incident.assigned",
            title=f"Incident {incident.incident_ref} Assigned",
            message=f"You were assigned incident '{incident.title}'.",
            dedup_key=f"inc_reassign:{incident.id}:{assignee_id}:{now_ts}",
            resource_type="incident",
            resource_id=incident.id,
        )
    return success_response(data={"incident": serialize_incident(incident)}, status_code=200)


@incidents_bp.post("/<int:incident_id>/alerts")
@require_permissions("incidents:write")
def link_alerts(incident_id: int):
    """Associate additional authorized alerts with an incident."""
    incident = db.session.get(SecurityIncident, incident_id)
    if not incident:
        return error_response("NOT_FOUND", "Incident not found", 404)
    if not user_can_access_incident(g.current_user, incident):
        return error_response("FORBIDDEN", "Not authorized to modify this incident", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = LinkAlertsSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    linked = []
    for aid in data["alert_ids"]:
        alert = db.session.get(Alert, aid)
        if not alert:
            return error_response("NOT_FOUND", f"Alert {aid} not found", 404)
        src = db.session.get(LogSource, alert.source_id)
        if not src or not user_can_access_source(g.current_user, src, require_write=False):
            return error_response("FORBIDDEN", f"Not authorized for alert {aid}", 403)
        if not IncidentAlert.query.filter_by(incident_id=incident.id, alert_id=aid).first():
            db.session.add(
                IncidentAlert(incident_id=incident.id, alert_id=aid, linked_by=g.current_user.id)
            )
            linked.append(aid)

    if linked:
        db.session.add(
            IncidentActivity(
                incident_id=incident.id,
                actor_id=g.current_user.id,
                actor_email=g.current_user.email,
                activity_type="alert_linked",
                details_json={"alert_ids": linked},
            )
        )
        db.session.commit()
    return success_response(data={"incident": serialize_incident(incident)}, status_code=200)


@incidents_bp.get("/<int:incident_id>/timeline")
@require_permissions("incidents:read")
def get_incident_timeline(incident_id: int):
    """Return incident activity timeline (filtering internal notes if unauthorized)."""
    incident = db.session.get(SecurityIncident, incident_id)
    if not incident:
        return error_response("NOT_FOUND", "Incident not found", 404)
    if not user_can_access_incident(g.current_user, incident):
        return error_response("FORBIDDEN", "Not authorized to access this incident", 403)

    can_internal = "investigations:internal_notes" in g.current_user.get_permission_codes()
    query = IncidentActivity.query.filter_by(incident_id=incident.id)
    if not can_internal:
        query = query.filter(IncidentActivity.is_internal.is_(False))
    items = query.order_by(IncidentActivity.id.desc()).all()

    return success_response(
        data={
            "timeline": [
                {
                    "id": a.id,
                    "actor_email": a.actor_email,
                    "activity_type": a.activity_type,
                    "from_status": a.from_status,
                    "to_status": a.to_status,
                    "details": a.details_json or {},
                    "is_internal": a.is_internal,
                    "created_at": a.created_at.isoformat() if a.created_at else None,
                }
                for a in items
            ]
        },
        status_code=200,
    )


@incidents_bp.get("/<int:incident_id>/history")
@require_permissions("incidents:read")
def get_incident_assignment_history(incident_id: int):
    """Return incident ownership assignment history."""
    incident = db.session.get(SecurityIncident, incident_id)
    if not incident:
        return error_response("NOT_FOUND", "Incident not found", 404)
    if not user_can_access_incident(g.current_user, incident):
        return error_response("FORBIDDEN", "Not authorized to access this incident", 403)

    rows = (
        IncidentAssignmentHistory.query.filter_by(incident_id=incident.id)
        .order_by(IncidentAssignmentHistory.id.desc())
        .all()
    )
    return success_response(
        data={
            "history": [
                {
                    "id": r.id,
                    "previous_assignee_id": r.previous_assignee_id,
                    "new_assignee_id": r.new_assignee_id,
                    "assigned_by_email": r.assigned_by_email,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                }
                for r in rows
            ]
        },
        status_code=200,
    )


@incidents_bp.post("/<int:incident_id>/notes")
@require_permissions("incidents:write")
def add_incident_note(incident_id: int):
    """Add an analyst note to an incident's timeline."""
    incident = db.session.get(SecurityIncident, incident_id)
    if not incident:
        return error_response("NOT_FOUND", "Incident not found", 404)
    if not user_can_access_incident(g.current_user, incident):
        return error_response("FORBIDDEN", "Not authorized to modify this incident", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = TextNoteSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    note = IncidentActivity(
        incident_id=incident.id,
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        activity_type="note_added",
        details_json={"content": data["content"].strip()},
        is_internal=data["is_internal"],
    )
    db.session.add(note)
    db.session.commit()
    return success_response(
        data={
            "note": {
                "id": note.id,
                "content": data["content"].strip(),
                "is_internal": note.is_internal,
            }
        },
        status_code=201,
    )
