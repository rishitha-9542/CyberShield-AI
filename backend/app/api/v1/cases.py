"""Security Case Management REST API endpoints."""

import csv
from datetime import datetime, timezone
import io
import json
from flask import Blueprint, Response, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.soc import (
    CaseActivity,
    CaseAssignmentHistory,
    CaseComment,
    CaseIncident,
    SecurityCase,
    SecurityIncident,
    SlaTracking,
)
from app.models.user import User
from app.schemas.soc import (
    AssignUserSchema,
    CreateCaseSchema,
    LinkIncidentsSchema,
    TextNoteSchema,
    UpdateCaseSchema,
    UpdateCaseStatusSchema,
)
from app.services.audit_service import record_audit_event
from app.services.sla_service import create_sla_tracking
from app.services.soc_service import (
    _gen_ref,
    serialize_case,
    user_can_access_case,
    user_can_access_incident,
)
from app.tasks.notification_tasks import dispatch_notification
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

cases_bp = Blueprint("cases", __name__, url_prefix="/cases")


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _get_authorized_filtered_cases():
    """Return RBAC-scoped filtered SecurityCase records."""
    query = SecurityCase.query
    if status := request.args.get("status", type=str):
        query = query.filter(SecurityCase.status == status.lower())
    if severity := request.args.get("severity", type=str):
        query = query.filter(SecurityCase.severity == severity.lower())
    if search_q := request.args.get("q", type=str):
        pattern = f"%{search_q.strip()}%"
        query = query.filter(
            (SecurityCase.title.ilike(pattern)) | (SecurityCase.case_ref.ilike(pattern))
        )

    all_cases = query.order_by(SecurityCase.id.desc()).all()
    return [c for c in all_cases if user_can_access_case(g.current_user, c)]


@cases_bp.get("")
@require_permissions("cases:read")
def list_cases():
    """List security cases with status/severity filters and pagination."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    authorized = _get_authorized_filtered_cases()
    start = (page - 1) * per_page
    end = start + per_page
    paged = authorized[start:end]

    return success_response(
        data={"cases": [serialize_case(c) for c in paged]},
        meta={"page": page, "per_page": per_page, "total": len(authorized)},
        status_code=200,
    )


@cases_bp.get("/summary")
@require_permissions("cases:read")
def cases_summary():
    """Return RBAC-scoped security case backlog, overdue, and breakdown metrics."""
    authorized = _get_authorized_filtered_cases()
    now = datetime.now(timezone.utc)

    by_status: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_priority: dict[str, int] = {}
    open_cases = 0
    unassigned_open_cases = 0
    overdue_cases = 0

    for item in authorized:
        st = (item.status or "unknown").lower()
        sev = (item.severity or "unknown").lower()
        pri = (item.priority or "unknown").lower()
        by_status[st] = by_status.get(st, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_priority[pri] = by_priority.get(pri, 0) + 1

        if st not in {"resolved", "closed"}:
            open_cases += 1
            if item.owner_id is None:
                unassigned_open_cases += 1
            if item.due_at is not None:
                due_utc = (
                    item.due_at
                    if item.due_at.tzinfo is not None
                    else item.due_at.replace(tzinfo=timezone.utc)
                )
                if due_utc < now:
                    overdue_cases += 1

    return success_response(
        data={
            "total_cases": len(authorized),
            "open_cases": open_cases,
            "unassigned_open_cases": unassigned_open_cases,
            "overdue_cases": overdue_cases,
            "by_status": by_status,
            "by_severity": by_severity,
            "by_priority": by_priority,
        },
        status_code=200,
    )


@cases_bp.get("/export")
@require_permissions("cases:read")
def export_cases():
    """Export authorized security cases as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    authorized = _get_authorized_filtered_cases()[:limit]
    serialized = [serialize_case(c) for c in authorized]

    record_audit_event(
        event_type="cases.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="security_case",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"cases": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=security-cases.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "case_ref",
            "title",
            "category",
            "severity",
            "priority",
            "status",
            "owner_id",
            "created_at",
        ]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("case_ref")),
                _safe_csv_cell(item.get("title")),
                _safe_csv_cell(item.get("category")),
                _safe_csv_cell(item.get("severity")),
                _safe_csv_cell(item.get("priority")),
                _safe_csv_cell(item.get("status")),
                _safe_csv_cell(item.get("owner_id")),
                _safe_csv_cell(item.get("created_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=security-cases.csv"},
    )


@cases_bp.post("")
@require_permissions("cases:write")
def create_case():
    """Create a security case and link initial incidents."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateCaseSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    owner_id = data.get("owner_id") or g.current_user.id
    owner = db.session.get(User, owner_id)
    if not owner or not owner.is_active:
        return error_response("BAD_REQUEST", "Owner user not found or inactive", 400)

    incident_ids = list(dict.fromkeys(data.get("incident_ids") or []))
    for iid in incident_ids:
        inc = db.session.get(SecurityIncident, iid)
        if not inc:
            return error_response("NOT_FOUND", f"Incident {iid} not found", 404)
        if not user_can_access_incident(g.current_user, inc):
            return error_response("FORBIDDEN", f"Not authorized for incident {iid}", 403)

    case_obj = SecurityCase(
        case_ref=_gen_ref("CASE"),
        title=data["title"].strip(),
        description=data.get("description", "").strip(),
        category=data.get("category", "investigation").strip(),
        severity=data.get("severity", "medium"),
        priority=data.get("priority", "p3"),
        status="open",
        owner_id=owner_id,
        collaborator_ids=data.get("collaborator_ids", []),
        due_at=data.get("due_at"),
        created_by=g.current_user.id,
    )
    db.session.add(case_obj)
    db.session.flush()

    for iid in incident_ids:
        db.session.add(
            CaseIncident(case_id=case_obj.id, incident_id=iid, linked_by=g.current_user.id)
        )

    db.session.add(
        CaseActivity(
            case_id=case_obj.id,
            actor_id=g.current_user.id,
            actor_email=g.current_user.email,
            activity_type="created",
            to_status="open",
            details_json={"incident_ids": incident_ids},
        )
    )
    create_sla_tracking("case", case_obj.id, case_obj.priority)
    db.session.commit()

    record_audit_event(
        event_type="case.created",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="security_case",
        resource_id=case_obj.id,
        details={"case_ref": case_obj.case_ref},
    )
    if owner_id != g.current_user.id:
        dispatch_notification(
            user_id=owner_id,
            event_type="case.assigned",
            title=f"Case {case_obj.case_ref} Assigned",
            message=f"You are the owner of case '{case_obj.title}'.",
            dedup_key=f"case_assign:{case_obj.id}:{owner_id}",
            resource_type="case",
            resource_id=case_obj.id,
        )
    return success_response(data={"case": serialize_case(case_obj)}, status_code=201)


@cases_bp.get("/<int:case_id>")
@require_permissions("cases:read")
def get_case(case_id: int):
    """Retrieve case details and authorized comments."""
    case_obj = db.session.get(SecurityCase, case_id)
    if not case_obj:
        return error_response("NOT_FOUND", "Case not found", 404)
    if not user_can_access_case(g.current_user, case_obj):
        return error_response("FORBIDDEN", "Not authorized to access this case", 403)

    can_internal = "cases:internal_comments" in g.current_user.get_permission_codes()
    comments_q = CaseComment.query.filter_by(case_id=case_obj.id)
    if not can_internal:
        comments_q = comments_q.filter(CaseComment.is_internal.is_(False))
    comments = comments_q.order_by(CaseComment.id.asc()).all()

    return success_response(
        data={
            "case": serialize_case(case_obj),
            "comments": [
                {
                    "id": c.id,
                    "author_email": c.author_email,
                    "content": c.content,
                    "is_internal": c.is_internal,
                    "created_at": c.created_at.isoformat() if c.created_at else None,
                }
                for c in comments
            ],
        },
        status_code=200,
    )


@cases_bp.patch("/<int:case_id>")
@require_permissions("cases:write")
def update_case(case_id: int):
    """Update case metadata or collaborators."""
    case_obj = db.session.get(SecurityCase, case_id)
    if not case_obj:
        return error_response("NOT_FOUND", "Case not found", 404)
    if not user_can_access_case(g.current_user, case_obj):
        return error_response("FORBIDDEN", "Not authorized to modify this case", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateCaseSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    for field in ("title", "description"):
        if data.get(field) is not None:
            setattr(case_obj, field, data[field].strip())
    for field in ("severity", "priority", "collaborator_ids", "due_at"):
        if data.get(field) is not None:
            setattr(case_obj, field, data[field])

    db.session.commit()
    return success_response(data={"case": serialize_case(case_obj)}, status_code=200)


@cases_bp.patch("/<int:case_id>/assign")
@require_permissions("cases:write")
def assign_case(case_id: int):
    """Assign case owner and record assignment history."""
    case_obj = db.session.get(SecurityCase, case_id)
    if not case_obj:
        return error_response("NOT_FOUND", "Case not found", 404)
    if not user_can_access_case(g.current_user, case_obj):
        return error_response("FORBIDDEN", "Not authorized to assign this case", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = AssignUserSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    owner_id = data["assigned_to"]
    if owner_id is not None:
        owner = db.session.get(User, owner_id)
        if not owner or not owner.is_active:
            return error_response("BAD_REQUEST", "Owner user not found or inactive", 400)

    prev = case_obj.owner_id
    case_obj.owner_id = owner_id
    db.session.add(
        CaseAssignmentHistory(
            case_id=case_obj.id,
            previous_owner_id=prev,
            new_owner_id=owner_id,
            assigned_by_id=g.current_user.id,
            assigned_by_email=g.current_user.email,
        )
    )
    db.session.add(
        CaseActivity(
            case_id=case_obj.id,
            actor_id=g.current_user.id,
            actor_email=g.current_user.email,
            activity_type="assigned",
            details_json={"previous_owner_id": prev, "new_owner_id": owner_id},
        )
    )
    db.session.commit()
    if owner_id is not None:
        now_ts = int(datetime.now(timezone.utc).timestamp())
        dispatch_notification(
            user_id=owner_id,
            event_type="case.assigned",
            title=f"Case {case_obj.case_ref} Assigned",
            message=f"You have been assigned case '{case_obj.title}'.",
            dedup_key=f"case_reassign:{case_obj.id}:{owner_id}:{now_ts}",
            resource_type="case",
            resource_id=case_obj.id,
        )
    return success_response(data={"case": serialize_case(case_obj)}, status_code=200)


@cases_bp.patch("/<int:case_id>/status")
@require_permissions("cases:write")
def update_case_status(case_id: int):
    """Transition case status and record closure summary if closed."""
    case_obj = db.session.get(SecurityCase, case_id)
    if not case_obj:
        return error_response("NOT_FOUND", "Case not found", 404)
    if not user_can_access_case(g.current_user, case_obj):
        return error_response("FORBIDDEN", "Not authorized to modify this case", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateCaseStatusSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    old_status = case_obj.status
    new_status = data["status"]
    now = datetime.now(timezone.utc)
    case_obj.status = new_status
    if data.get("closure_reason") is not None:
        case_obj.closure_reason = data["closure_reason"].strip()
    if data.get("final_summary") is not None:
        case_obj.final_summary = data["final_summary"].strip()

    tracking = SlaTracking.query.filter_by(resource_type="case", resource_id=case_obj.id).first()
    if tracking and tracking.first_responded_at is None and new_status != "open":
        tracking.first_responded_at = now
    if new_status in ("resolved", "closed"):
        case_obj.closed_at = now
        if tracking:
            tracking.resolved_at = now

    db.session.add(
        CaseActivity(
            case_id=case_obj.id,
            actor_id=g.current_user.id,
            actor_email=g.current_user.email,
            activity_type="status_changed",
            from_status=old_status,
            to_status=new_status,
        )
    )
    db.session.commit()
    return success_response(data={"case": serialize_case(case_obj)}, status_code=200)


@cases_bp.post("/<int:case_id>/incidents")
@require_permissions("cases:write")
def link_incidents_to_case(case_id: int):
    """Link authorized incidents to a case."""
    case_obj = db.session.get(SecurityCase, case_id)
    if not case_obj:
        return error_response("NOT_FOUND", "Case not found", 404)
    if not user_can_access_case(g.current_user, case_obj):
        return error_response("FORBIDDEN", "Not authorized to modify this case", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = LinkIncidentsSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    linked = []
    for iid in data["incident_ids"]:
        inc = db.session.get(SecurityIncident, iid)
        if not inc:
            return error_response("NOT_FOUND", f"Incident {iid} not found", 404)
        if not user_can_access_incident(g.current_user, inc):
            return error_response("FORBIDDEN", f"Not authorized for incident {iid}", 403)
        if not CaseIncident.query.filter_by(case_id=case_obj.id, incident_id=iid).first():
            db.session.add(
                CaseIncident(case_id=case_obj.id, incident_id=iid, linked_by=g.current_user.id)
            )
            linked.append(iid)

    if linked:
        db.session.add(
            CaseActivity(
                case_id=case_obj.id,
                actor_id=g.current_user.id,
                actor_email=g.current_user.email,
                activity_type="incident_linked",
                details_json={"incident_ids": linked},
            )
        )
        db.session.commit()
    return success_response(data={"case": serialize_case(case_obj)}, status_code=200)


@cases_bp.post("/<int:case_id>/comments")
@require_permissions("cases:internal_comments")
def add_case_comment(case_id: int):
    """Add an internal or shared comment to a case."""
    case_obj = db.session.get(SecurityCase, case_id)
    if not case_obj:
        return error_response("NOT_FOUND", "Case not found", 404)
    if not user_can_access_case(g.current_user, case_obj):
        return error_response("FORBIDDEN", "Not authorized to comment on this case", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = TextNoteSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    comment = CaseComment(
        case_id=case_obj.id,
        author_id=g.current_user.id,
        author_email=g.current_user.email,
        content=data["content"].strip(),
        is_internal=data["is_internal"],
    )
    db.session.add(comment)
    db.session.add(
        CaseActivity(
            case_id=case_obj.id,
            actor_id=g.current_user.id,
            actor_email=g.current_user.email,
            activity_type="comment_added",
        )
    )
    db.session.commit()

    if case_obj.owner_id and case_obj.owner_id != g.current_user.id:
        dispatch_notification(
            user_id=case_obj.owner_id,
            event_type="case.comment",
            title=f"New Comment on {case_obj.case_ref}",
            message=f"{g.current_user.username} commented on case '{case_obj.title}'.",
            dedup_key=f"case_comment:{case_obj.id}:{comment.id}",
            resource_type="case",
            resource_id=case_obj.id,
        )
    return success_response(
        data={
            "comment": {
                "id": comment.id,
                "content": comment.content,
                "is_internal": comment.is_internal,
            }
        },
        status_code=201,
    )


@cases_bp.get("/<int:case_id>/timeline")
@require_permissions("cases:read")
def get_case_timeline(case_id: int):
    """Return case activity timeline."""
    case_obj = db.session.get(SecurityCase, case_id)
    if not case_obj:
        return error_response("NOT_FOUND", "Case not found", 404)
    if not user_can_access_case(g.current_user, case_obj):
        return error_response("FORBIDDEN", "Not authorized to access this case", 403)

    rows = CaseActivity.query.filter_by(case_id=case_obj.id).order_by(CaseActivity.id.desc()).all()
    return success_response(
        data={
            "timeline": [
                {
                    "id": r.id,
                    "actor_email": r.actor_email,
                    "activity_type": r.activity_type,
                    "from_status": r.from_status,
                    "to_status": r.to_status,
                    "details": r.details_json or {},
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                }
                for r in rows
            ]
        },
        status_code=200,
    )
