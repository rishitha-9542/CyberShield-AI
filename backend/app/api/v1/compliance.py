"""REST API endpoints for compliance frameworks, controls, assessments, evidence, and gaps."""

import csv
import io
import json

from flask import Blueprint, Response, g, request

from app.extensions import db
from app.models.compliance import ComplianceAssessment, ComplianceFramework, ComplianceGap
from app.services.audit_service import record_audit_event
from app.services.compliance_service import (
    _accessible_controls,
    assess_control,
    attach_evidence,
    calculate_framework_score,
    create_control,
    create_gap,
    seed_default_frameworks,
    serialize_assessment,
    serialize_control,
    serialize_gap,
)
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

compliance_bp = Blueprint("compliance", __name__, url_prefix="/compliance")


@compliance_bp.route("/frameworks", methods=["GET"])
@require_permissions("compliance:read")
def list_frameworks_endpoint():
    frameworks = ComplianceFramework.query.filter_by(is_active=True).all()
    if not frameworks:
        frameworks = seed_default_frameworks()
    return success_response(
        {"items": [calculate_framework_score(fw, g.current_user) for fw in frameworks]}
    )


@compliance_bp.route("/frameworks/<int:framework_id>/controls", methods=["GET"])
@require_permissions("compliance:read")
def list_controls_endpoint(framework_id: int):
    fw = db.session.get(ComplianceFramework, framework_id)
    if not fw:
        return error_response("Compliance framework not found", "NOT_FOUND", 404)
    controls = _accessible_controls(framework_id, g.current_user)
    return success_response(
        {
            "framework": calculate_framework_score(fw, g.current_user),
            "controls": [serialize_control(c) for c in controls],
        }
    )


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


@compliance_bp.route("/frameworks/<int:framework_id>/export", methods=["GET"])
@require_permissions("compliance:read")
def export_controls_endpoint(framework_id: int):
    """Export authorized compliance framework controls as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("format must be csv or json", "VALIDATION_ERROR", 400)

    fw = db.session.get(ComplianceFramework, framework_id)
    if not fw:
        return error_response("Compliance framework not found", "NOT_FOUND", 404)

    fw_summary = calculate_framework_score(fw, g.current_user)
    controls = [serialize_control(c) for c in _accessible_controls(framework_id, g.current_user)]

    record_audit_event(
        event_type="compliance.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="compliance_framework",
        resource_id=framework_id,
        details={"format": export_format, "count": len(controls)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"framework": fw_summary, "controls": controls}, indent=2),
            mimetype="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=compliance-{framework_id}.json"
            },
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "control_code", "title", "category", "status", "verification_mode"]
    )
    for item in controls:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("control_code")),
                _safe_csv_cell(item.get("title")),
                _safe_csv_cell(item.get("category")),
                _safe_csv_cell(item.get("status")),
                _safe_csv_cell(item.get("verification_mode")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=compliance-{framework_id}.csv"
        },
    )


@compliance_bp.route("/frameworks/<int:framework_id>/controls", methods=["POST"])
@require_permissions("compliance:write")
def create_control_endpoint(framework_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        ctrl = create_control(framework_id, payload, g.current_user)
        return success_response(serialize_control(ctrl), status_code=201)
    except LookupError as exc:
        return error_response(str(exc), "NOT_FOUND", 404)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@compliance_bp.route("/controls/<int:control_id>/assessments", methods=["POST"])
@require_permissions("compliance:write")
def assess_control_endpoint(control_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        assessment = assess_control(control_id, payload, g.current_user)
        return success_response(serialize_assessment(assessment), status_code=201)
    except LookupError as exc:
        return error_response(str(exc), "NOT_FOUND", 404)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@compliance_bp.route("/assessments", methods=["GET"])
@require_permissions("compliance:read")
def list_assessments_endpoint():
    assessments = (
        ComplianceAssessment.query.order_by(ComplianceAssessment.id.desc()).limit(100).all()
    )
    return success_response({"items": [serialize_assessment(a) for a in assessments]})


@compliance_bp.route("/assessments/<int:assessment_id>/evidence", methods=["POST"])
@require_permissions("compliance:write")
def attach_evidence_endpoint(assessment_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        ev = attach_evidence(assessment_id, payload, g.current_user)
        return success_response(
            {
                "id": ev.id,
                "assessment_id": ev.assessment_id,
                "evidence_type": ev.evidence_type,
                "title": ev.title,
                "provenance_source": ev.provenance_source,
            },
            status_code=201,
        )
    except LookupError as exc:
        return error_response(str(exc), "NOT_FOUND", 404)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@compliance_bp.route("/controls/<int:control_id>/gaps", methods=["POST"])
@require_permissions("compliance:write")
def create_gap_endpoint(control_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        gap = create_gap(control_id, payload, g.current_user)
        return success_response(serialize_gap(gap), status_code=201)
    except LookupError as exc:
        return error_response(str(exc), "NOT_FOUND", 404)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@compliance_bp.route("/gaps", methods=["GET"])
@require_permissions("compliance:read")
def list_gaps_endpoint():
    gaps = ComplianceGap.query.order_by(ComplianceGap.id.desc()).limit(100).all()
    return success_response({"items": [serialize_gap(gp) for gp in gaps]})


@compliance_bp.route("/gaps/export", methods=["GET"])
@require_permissions("compliance:read")
def export_gaps_endpoint():
    """Export compliance gaps as formula-safe CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("format must be csv or json", "VALIDATION_ERROR", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    gaps = ComplianceGap.query.order_by(ComplianceGap.id.desc()).limit(limit).all()
    serialized = [serialize_gap(gp) for gp in gaps]

    record_audit_event(
        event_type="compliance.gaps.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="compliance_gap",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"items": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=compliance-gaps.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "control_id", "title", "severity", "status", "due_date"])
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("control_id")),
                _safe_csv_cell(item.get("title")),
                _safe_csv_cell(item.get("severity")),
                _safe_csv_cell(item.get("status")),
                _safe_csv_cell(item.get("due_date")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=compliance-gaps.csv"},
    )
