"""Security Monitoring dashboard and Risk Assessment API endpoints."""

from flask import Blueprint, g, request

from app.models.detection import RiskAssessment
from app.services.ingestion_service import get_accessible_source_ids
from app.services.monitoring_service import get_monitoring_dashboard
from app.utils.auth_decorators import require_permissions
from app.utils.responses import success_response

monitoring_bp = Blueprint("monitoring", __name__, url_prefix="/monitoring")


@monitoring_bp.get("/dashboard")
@require_permissions("risk:read")
def monitoring_dashboard():
    """Return real-time SIEM monitoring dashboard metrics and trends."""
    data = get_monitoring_dashboard(g.current_user)
    return success_response(data=data, status_code=200)


@monitoring_bp.get("/risk")
@require_permissions("risk:read")
def list_risk_assessments():
    """List transparent risk assessments with explanations scoped to user access."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))

    query = RiskAssessment.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        query = query.filter(RiskAssessment.source_id.in_(accessible_ids))

    pagination = query.order_by(RiskAssessment.score.desc(), RiskAssessment.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    items = [
        {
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
        for r in pagination.items
    ]
    return success_response(
        data={"assessments": items},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )
