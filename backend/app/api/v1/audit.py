"""Security audit log query endpoint."""

from flask import Blueprint, request

from app.models.audit import AuditLog
from app.utils.auth_decorators import require_permissions
from app.utils.responses import success_response

audit_bp = Blueprint("audit", __name__, url_prefix="/audit")


@audit_bp.get("/logs")
@require_permissions("audit:read")
def list_audit_logs():
    """Return paginated security audit events with optional event_type filter."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    event_type = request.args.get("event_type", type=str)

    query = AuditLog.query
    if event_type:
        query = query.filter(AuditLog.event_type == event_type)

    pagination = query.order_by(AuditLog.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    items = [
        {
            "id": entry.id,
            "actor_id": entry.actor_id,
            "actor_email": entry.actor_email,
            "actor_ip": entry.actor_ip,
            "event_type": entry.event_type,
            "outcome": entry.outcome,
            "resource_type": entry.resource_type,
            "resource_id": entry.resource_id,
            "details": entry.details_json or {},
            "created_at": entry.created_at.isoformat() if entry.created_at else None,
        }
        for entry in pagination.items
    ]
    return success_response(
        data={"logs": items},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )
