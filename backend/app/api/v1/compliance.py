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


@compliance_bp.route("/assessments/summary", methods=["GET"])
@require_permissions("compliance:read")
def compliance_assessments_summary_endpoint():
    """Return compliance assessment and gap posture summary, optionally filtered by framework."""
    framework_id = request.args.get("framework_id", type=int)

    assessment_query = ComplianceAssessment.query
    gap_query = ComplianceGap.query
    if framework_id is not None:
        assessment_query = assessment_query.filter(
            ComplianceAssessment.framework_id == framework_id
        )
        gap_query = gap_query.filter(ComplianceGap.framework_id == framework_id)

    assessments = assessment_query.all()
    gaps = gap_query.all()

    by_status: dict[str, int] = {}
    by_verification_type: dict[str, int] = {}
    for item in assessments:
        st = (item.status or "unknown").lower()
        vt = (item.verification_type or "unknown").lower()
        by_status[st] = by_status.get(st, 0) + 1
        by_verification_type[vt] = by_verification_type.get(vt, 0) + 1

    open_gaps = 0
    open_gaps_by_severity: dict[str, int] = {}
    for gp in gaps:
        st = (gp.status or "unknown").lower()
        if st not in {"closed", "resolved", "remediated"}:
            open_gaps += 1
            sev = (gp.severity or "unknown").lower()
            open_gaps_by_severity[sev] = open_gaps_by_severity.get(sev, 0) + 1

    return success_response(
        data={
            "framework_id": framework_id,
            "total_assessments": len(assessments),
            "assessments_by_status": by_status,
            "assessments_by_verification_type": by_verification_type,
            "total_gaps": len(gaps),
            "open_gaps": open_gaps,
            "open_gaps_by_severity": open_gaps_by_severity,
        },
        status_code=200,
    )
