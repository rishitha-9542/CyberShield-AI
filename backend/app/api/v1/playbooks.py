"""REST API endpoints for defensive incident response playbooks and checklists."""

import csv
import io
import json

from flask import Blueprint, Response, g, request

from app.models.playbook import IncidentPlaybookRun, ResponsePlaybook
from app.services.audit_service import record_audit_event
from app.services.playbook_service import (
    attach_playbook_to_incident,
    create_playbook,
    seed_default_playbooks,
    serialize_playbook,
    serialize_playbook_run,
    update_playbook_step,
)
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

playbooks_bp = Blueprint("playbooks", __name__, url_prefix="/playbooks")


@playbooks_bp.get("")
@require_permissions("incidents:read")
def list_playbooks_endpoint():
    """List active defensive response playbooks (seeding defaults on first query)."""
    playbooks = ResponsePlaybook.query.filter_by(is_active=True).all()
    if not playbooks:
        playbooks = seed_default_playbooks()
    return success_response({"items": [serialize_playbook(p) for p in playbooks]})


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


@playbooks_bp.get("/export")
@require_permissions("incidents:read")
def export_playbooks_endpoint():
    """Export active defensive response playbooks as formula-safe CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("format must be csv or json", "VALIDATION_ERROR", 400)

    playbooks = ResponsePlaybook.query.filter_by(is_active=True).all()
    if not playbooks:
        playbooks = seed_default_playbooks()
    serialized = [serialize_playbook(p) for p in playbooks]

    record_audit_event(
        event_type="playbooks.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="response_playbook",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"items": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=response-playbooks.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "code", "title", "category", "severity_scope", "step_count"])
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("code")),
                _safe_csv_cell(item.get("title")),
                _safe_csv_cell(item.get("category")),
                _safe_csv_cell(item.get("severity_scope")),
                _safe_csv_cell(len(item.get("steps_json") or [])),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=response-playbooks.csv"},
    )


@playbooks_bp.post("")
@require_permissions("incidents:write")
def create_playbook_endpoint():
    """Create a custom defensive response playbook."""
    payload = request.get_json(silent=True) or {}
    try:
        pb = create_playbook(payload, g.current_user)
        return success_response(serialize_playbook(pb), status_code=201)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@playbooks_bp.get("/incidents/<int:incident_id>")
@require_permissions("incidents:read")
def list_incident_playbooks_endpoint(incident_id: int):
    """List playbook runs attached to a security incident."""
    runs = (
        IncidentPlaybookRun.query.filter_by(incident_id=incident_id)
        .order_by(IncidentPlaybookRun.id.desc())
        .all()
    )
    return success_response({"items": [serialize_playbook_run(r) for r in runs]})


@playbooks_bp.post("/incidents/<int:incident_id>/attach")
@require_permissions("incidents:write")
def attach_playbook_endpoint(incident_id: int):
    """Attach a defensive playbook to a security incident (idempotent)."""
    payload = request.get_json(silent=True) or {}
    pb_id = payload.get("playbook_id")
    if pb_id is None:
        return error_response("playbook_id is required", "VALIDATION_ERROR", 400)
    try:
        run = attach_playbook_to_incident(incident_id, int(pb_id), g.current_user)
        return success_response(serialize_playbook_run(run), status_code=201)
    except LookupError as exc:
        return error_response(str(exc), "NOT_FOUND", 404)
    except (TypeError, ValueError) as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@playbooks_bp.patch("/runs/<int:run_id>/steps/<int:step_number>")
@require_permissions("incidents:write")
def update_playbook_step_endpoint(run_id: int, step_number: int):
    """Update completion state and analyst notes for a playbook checklist step."""
    payload = request.get_json(silent=True) or {}
    try:
        run = update_playbook_step(
            run_id=run_id,
            step_number=step_number,
            completed=bool(payload.get("completed", True)),
            notes=payload.get("notes", ""),
            user=g.current_user,
        )
        return success_response(serialize_playbook_run(run), status_code=200)
    except LookupError as exc:
        return error_response(str(exc), "NOT_FOUND", 404)
