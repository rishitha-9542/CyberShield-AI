"""Investigation Workspace REST API endpoints."""

import csv
import io
import json

from flask import Blueprint, Response, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.soc import (
    Investigation,
    InvestigationEvidence,
    InvestigationFinding,
    InvestigationNote,
    SecurityIncident,
)
from app.schemas.soc import (
    CreateEvidenceSchema,
    CreateFindingSchema,
    CreateInvestigationSchema,
    TextNoteSchema,
    UpdateInvestigationSchema,
)
from app.services.audit_service import record_audit_event
from app.services.soc_service import (
    _gen_ref,
    serialize_investigation,
    user_can_access_incident,
)
from app.tasks.notification_tasks import dispatch_notification
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

investigations_bp = Blueprint("investigations", __name__, url_prefix="/investigations")


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _get_authorized_investigations():
    """Return RBAC-scoped Investigation records."""
    incident_id = request.args.get("incident_id", type=int)
    query = Investigation.query
    if incident_id:
        query = query.filter(Investigation.incident_id == incident_id)

    all_items = query.order_by(Investigation.id.desc()).all()
    authorized = []
    for inv in all_items:
        inc = db.session.get(SecurityIncident, inv.incident_id)
        if inc and user_can_access_incident(g.current_user, inc):
            authorized.append(inv)
    return authorized


@investigations_bp.get("")
@require_permissions("investigations:read")
def list_investigations():
    """List investigations linked to authorized incidents."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    authorized = _get_authorized_investigations()

    start = (page - 1) * per_page
    end = start + per_page
    paged = authorized[start:end]
    return success_response(
        data={"investigations": [serialize_investigation(i) for i in paged]},
        meta={"page": page, "per_page": per_page, "total": len(authorized)},
        status_code=200,
    )


@investigations_bp.get("/summary")
@require_permissions("investigations:read")
def investigations_summary():
    """Return RBAC-scoped investigation workload, findings, and evidence summary."""
    authorized = _get_authorized_investigations()
    inv_ids = [inv.id for inv in authorized]

    by_status: dict[str, int] = {}
    open_investigations = 0
    unassigned_open_investigations = 0

    for inv in authorized:
        st = (inv.status or "unknown").lower()
        by_status[st] = by_status.get(st, 0) + 1
        if st not in {"closed", "completed", "resolved"}:
            open_investigations += 1
            if inv.assigned_to is None:
                unassigned_open_investigations += 1

    total_findings = (
        InvestigationFinding.query.filter(
            InvestigationFinding.investigation_id.in_(inv_ids)
        ).count()
        if inv_ids
        else 0
    )
    total_evidence_items = (
        InvestigationEvidence.query.filter(
            InvestigationEvidence.investigation_id.in_(inv_ids)
        ).count()
        if inv_ids
        else 0
    )

    return success_response(
        data={
            "total_investigations": len(authorized),
            "open_investigations": open_investigations,
            "unassigned_open_investigations": unassigned_open_investigations,
            "by_status": by_status,
            "total_findings": total_findings,
            "total_evidence_items": total_evidence_items,
        },
        status_code=200,
    )


@investigations_bp.get("/export")
@require_permissions("investigations:read")
def export_investigations():
    """Export authorized investigations as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    authorized = _get_authorized_investigations()[:limit]
    serialized = [serialize_investigation(i) for i in authorized]

    record_audit_event(
        event_type="investigations.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="investigation",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"investigations": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=investigations.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "investigation_ref",
            "incident_id",
            "title",
            "status",
            "assigned_to",
            "created_at",
        ]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("investigation_ref")),
                _safe_csv_cell(item.get("incident_id")),
                _safe_csv_cell(item.get("title")),
                _safe_csv_cell(item.get("status")),
                _safe_csv_cell(item.get("assigned_to")),
                _safe_csv_cell(item.get("created_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=investigations.csv"},
    )


@investigations_bp.post("")
@require_permissions("investigations:write")
def create_investigation():
    """Create a structured investigation workspace linked to an incident."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateInvestigationSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    incident = db.session.get(SecurityIncident, data["incident_id"])
    if not incident:
        return error_response("NOT_FOUND", "Incident not found", 404)
    if not user_can_access_incident(g.current_user, incident):
        return error_response("FORBIDDEN", "Not authorized for this incident", 403)

    inv = Investigation(
        investigation_ref=_gen_ref("INV"),
        incident_id=incident.id,
        title=data["title"].strip(),
        objective=data.get("objective", "").strip(),
        hypothesis=data.get("hypothesis", "").strip(),
        status="open",
        assigned_to=data.get("assigned_to") or g.current_user.id,
        created_by=g.current_user.id,
    )
    db.session.add(inv)
    db.session.commit()

    record_audit_event(
        event_type="investigation.created",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="investigation",
        resource_id=inv.id,
        details={"investigation_ref": inv.investigation_ref, "incident_id": incident.id},
    )
    return success_response(data={"investigation": serialize_investigation(inv)}, status_code=201)


@investigations_bp.get("/<int:investigation_id>")
@require_permissions("investigations:read")
def get_investigation(investigation_id: int):
    """Retrieve investigation details, findings, evidence, and authorized notes."""
    inv = db.session.get(Investigation, investigation_id)
    if not inv:
        return error_response("NOT_FOUND", "Investigation not found", 404)
    inc = db.session.get(SecurityIncident, inv.incident_id)
    if not inc or not user_can_access_incident(g.current_user, inc):
        return error_response("FORBIDDEN", "Not authorized to access this investigation", 403)

    findings = InvestigationFinding.query.filter_by(investigation_id=inv.id).all()
    evidence = InvestigationEvidence.query.filter_by(investigation_id=inv.id).all()

    can_internal = "investigations:internal_notes" in g.current_user.get_permission_codes()
    notes_q = InvestigationNote.query.filter_by(investigation_id=inv.id)
    if not can_internal:
        notes_q = notes_q.filter(InvestigationNote.is_internal.is_(False))
    notes = notes_q.order_by(InvestigationNote.id.asc()).all()

    return success_response(
        data={
            "investigation": serialize_investigation(inv),
            "findings": [
                {
                    "id": f.id,
                    "finding_type": f.finding_type,
                    "title": f.title,
                    "description": f.description,
                    "supporting_event_ids": f.supporting_event_ids or [],
                    "confidence": f.confidence,
                    "author_email": f.author_email,
                    "created_at": f.created_at.isoformat() if f.created_at else None,
                }
                for f in findings
            ],
            "evidence": [
                {
                    "id": e.id,
                    "evidence_type": e.evidence_type,
                    "reference_id": e.reference_id,
                    "summary": e.summary,
                    "metadata": e.metadata_json or {},
                    "added_by_email": e.added_by_email,
                    "created_at": e.created_at.isoformat() if e.created_at else None,
                }
                for e in evidence
            ],
            "notes": [
                {
                    "id": n.id,
                    "author_email": n.author_email,
                    "content": n.content,
                    "is_internal": n.is_internal,
                    "created_at": n.created_at.isoformat() if n.created_at else None,
                }
                for n in notes
            ],
        },
        status_code=200,
    )


@investigations_bp.patch("/<int:investigation_id>")
@require_permissions("investigations:write")
def update_investigation(investigation_id: int):
    """Update investigation status, hypothesis, or conclusion."""
    inv = db.session.get(Investigation, investigation_id)
    if not inv:
        return error_response("NOT_FOUND", "Investigation not found", 404)
    inc = db.session.get(SecurityIncident, inv.incident_id)
    if not inc or not user_can_access_incident(g.current_user, inc):
        return error_response("FORBIDDEN", "Not authorized to modify this investigation", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateInvestigationSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    for field in ("objective", "hypothesis", "conclusion"):
        if data.get(field) is not None:
            setattr(inv, field, data[field].strip())
    if data.get("status") is not None:
        inv.status = data["status"]
    if data.get("assigned_to") is not None:
        inv.assigned_to = data["assigned_to"]

    db.session.commit()
    return success_response(data={"investigation": serialize_investigation(inv)}, status_code=200)


@investigations_bp.post("/<int:investigation_id>/findings")
@require_permissions("investigations:write")
def add_finding(investigation_id: int):
    """Record an observed evidence finding or analyst hypothesis."""
    inv = db.session.get(Investigation, investigation_id)
    if not inv:
        return error_response("NOT_FOUND", "Investigation not found", 404)
    inc = db.session.get(SecurityIncident, inv.incident_id)
    if not inc or not user_can_access_incident(g.current_user, inc):
        return error_response("FORBIDDEN", "Not authorized to modify this investigation", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateFindingSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    finding = InvestigationFinding(
        investigation_id=inv.id,
        finding_type=data["finding_type"],
        title=data["title"].strip(),
        description=data["description"].strip(),
        supporting_event_ids=data.get("supporting_event_ids", []),
        confidence=data["confidence"],
        author_id=g.current_user.id,
        author_email=g.current_user.email,
    )
    db.session.add(finding)
    db.session.commit()
    return success_response(
        data={
            "finding": {
                "id": finding.id,
                "finding_type": finding.finding_type,
                "title": finding.title,
                "confidence": finding.confidence,
            }
        },
        status_code=201,
    )


@investigations_bp.post("/<int:investigation_id>/evidence")
@require_permissions("investigations:write")
def add_evidence(investigation_id: int):
    """Attach an evidence reference (event, alert, source, asset) to an investigation."""
    inv = db.session.get(Investigation, investigation_id)
    if not inv:
        return error_response("NOT_FOUND", "Investigation not found", 404)
    inc = db.session.get(SecurityIncident, inv.incident_id)
    if not inc or not user_can_access_incident(g.current_user, inc):
        return error_response("FORBIDDEN", "Not authorized to modify this investigation", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateEvidenceSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    ev = InvestigationEvidence(
        investigation_id=inv.id,
        evidence_type=data["evidence_type"],
        reference_id=data["reference_id"].strip(),
        summary=data.get("summary", "").strip(),
        metadata_json=data.get("metadata_json", {}),
        added_by_id=g.current_user.id,
        added_by_email=g.current_user.email,
    )
    db.session.add(ev)
    db.session.commit()
    return success_response(
        data={
            "evidence": {
                "id": ev.id,
                "evidence_type": ev.evidence_type,
                "reference_id": ev.reference_id,
            }
        },
        status_code=201,
    )


@investigations_bp.post("/<int:investigation_id>/notes")
@require_permissions("investigations:internal_notes")
def add_investigation_note(investigation_id: int):
    """Add an analyst note to an investigation and notify assignee."""
    inv = db.session.get(Investigation, investigation_id)
    if not inv:
        return error_response("NOT_FOUND", "Investigation not found", 404)
    inc = db.session.get(SecurityIncident, inv.incident_id)
    if not inc or not user_can_access_incident(g.current_user, inc):
        return error_response("FORBIDDEN", "Not authorized to modify this investigation", 403)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = TextNoteSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    note = InvestigationNote(
        investigation_id=inv.id,
        author_id=g.current_user.id,
        author_email=g.current_user.email,
        content=data["content"].strip(),
        is_internal=data["is_internal"],
    )
    db.session.add(note)
    db.session.commit()

    if inv.assigned_to and inv.assigned_to != g.current_user.id:
        dispatch_notification(
            user_id=inv.assigned_to,
            event_type="investigation.note",
            title=f"New Note on {inv.investigation_ref}",
            message=f"{g.current_user.username} added an investigation note.",
            dedup_key=f"inv_note:{inv.id}:{note.id}",
            resource_type="investigation",
            resource_id=inv.id,
        )
    return success_response(
        data={"note": {"id": note.id, "content": note.content, "is_internal": note.is_internal}},
        status_code=201,
    )
