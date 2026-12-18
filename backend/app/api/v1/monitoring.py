"""Security Monitoring dashboard and Risk Assessment API endpoints."""

import csv
import io
import json

from flask import Blueprint, Response, g, request

from app.models.detection import RiskAssessment
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import get_accessible_source_ids
from app.services.monitoring_service import get_monitoring_dashboard
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

monitoring_bp = Blueprint("monitoring", __name__, url_prefix="/monitoring")


@monitoring_bp.get("/dashboard")
@require_permissions("risk:read")
def monitoring_dashboard():
    """Return real-time SIEM monitoring dashboard metrics and trends."""
    data = get_monitoring_dashboard(g.current_user)
    return success_response(data=data, status_code=200)


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _serialize_risk(r: RiskAssessment) -> dict:
    return {
        "id": r.id,
        "alert_id": r.alert_id,
        "source_id": r.source_id,
        "score": r.score,
        "risk_level": r.risk_level,
        "event_severity_weight": r.event_severity_weight,
        "confidence_weight": r.confidence_weight,
        "asset_importance_weight": r.asset_importance_weight,
        "evidence_factor": r.evidence_factor,
        "inputs": r.inputs_json or {},
        "explanation": r.explanation,
        "assessed_at": r.assessed_at.isoformat() if r.assessed_at else None,
    }


def _build_risk_query():
    """Build RBAC-scoped RiskAssessment query."""
    query = RiskAssessment.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        query = query.filter(RiskAssessment.source_id.in_(accessible_ids))
    return query.order_by(RiskAssessment.score.desc(), RiskAssessment.id.desc())


@monitoring_bp.get("/risk")
@require_permissions("risk:read")
def list_risk_assessments():
    """List transparent risk assessments with explanations scoped to user access."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    query = _build_risk_query()

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={"assessments": [_serialize_risk(r) for r in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@monitoring_bp.get("/risk/export")
@require_permissions("risk:read")
def export_risk_assessments():
    """Export authorized transparent risk assessments as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    rows = _build_risk_query().limit(limit).all()
    serialized = [_serialize_risk(r) for r in rows]

    record_audit_event(
        event_type="risk.assessments.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="risk_assessment",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"assessments": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=risk-assessments.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "alert_id", "source_id", "score", "risk_level", "explanation", "assessed_at"]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("alert_id")),
                _safe_csv_cell(item.get("source_id")),
                _safe_csv_cell(item.get("score")),
                _safe_csv_cell(item.get("risk_level")),
                _safe_csv_cell(item.get("explanation")),
                _safe_csv_cell(item.get("assessed_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=risk-assessments.csv"},
    )
