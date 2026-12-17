"""REST API endpoints for compliance frameworks, controls, assessments, evidence, and gaps."""

from flask import Blueprint, g, request

from app.extensions import db
from app.models.compliance import ComplianceAssessment, ComplianceFramework, ComplianceGap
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
