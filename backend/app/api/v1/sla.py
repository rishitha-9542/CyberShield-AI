"""SLA policy and elapsed-time tracking REST API endpoints."""

from flask import Blueprint, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.soc import SlaPolicy, SlaTracking
from app.schemas.soc import CreateSlaPolicySchema, UpdateSlaPolicySchema
from app.services.audit_service import record_audit_event
from app.services.sla_service import (
    evaluate_sla_breach,
    seed_default_sla_policies,
    serialize_sla_tracking,
)
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

sla_bp = Blueprint("sla", __name__, url_prefix="/sla")


def _serialize_policy(pol: SlaPolicy) -> dict:
    return {
        "id": pol.id,
        "name": pol.name,
        "priority": pol.priority,
        "response_minutes": pol.response_minutes,
        "resolution_minutes": pol.resolution_minutes,
        "is_elapsed_time_only": pol.is_elapsed_time_only,
        "is_active": pol.is_active,
    }


@sla_bp.get("/policies")
@require_permissions("sla:read")
def list_policies():
    """List configured elapsed-time SLA policies."""
    seed_default_sla_policies()
    policies = SlaPolicy.query.order_by(SlaPolicy.priority.asc()).all()
    return success_response(
        data={"policies": [_serialize_policy(p) for p in policies]}, status_code=200
    )


@sla_bp.post("/policies")
@require_permissions("sla:write")
def create_policy():
    """Create a new SLA policy."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateSlaPolicySchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    if SlaPolicy.query.filter(
        (SlaPolicy.priority == data["priority"]) | (SlaPolicy.name == data["name"].strip())
    ).first():
        return error_response(
            "CONFLICT", "SLA policy for this priority or name already exists", 409
        )

    policy = SlaPolicy(
        name=data["name"].strip(),
        priority=data["priority"],
        response_minutes=data["response_minutes"],
        resolution_minutes=data["resolution_minutes"],
        is_elapsed_time_only=True,
        is_active=data["is_active"],
    )
    db.session.add(policy)
    db.session.commit()

    record_audit_event(
        event_type="sla.policy.created",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="sla_policy",
        resource_id=policy.id,
        details={"priority": policy.priority},
    )
    return success_response(data={"policy": _serialize_policy(policy)}, status_code=201)


@sla_bp.patch("/policies/<int:policy_id>")
@require_permissions("sla:write")
def update_policy(policy_id: int):
    """Update an existing SLA policy and audit the change."""
    policy = db.session.get(SlaPolicy, policy_id)
    if not policy:
        return error_response("NOT_FOUND", "SLA policy not found", 404)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateSlaPolicySchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    for field in ("name", "response_minutes", "resolution_minutes", "is_active"):
        if data.get(field) is not None:
            val = data[field].strip() if isinstance(data[field], str) else data[field]
            setattr(policy, field, val)

    db.session.commit()
    record_audit_event(
        event_type="sla.policy.updated",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="sla_policy",
        resource_id=policy.id,
        details={
            "response_minutes": policy.response_minutes,
            "resolution_minutes": policy.resolution_minutes,
        },
    )
    return success_response(data={"policy": _serialize_policy(policy)}, status_code=200)


@sla_bp.get("/tracking")
@require_permissions("sla:read")
def list_sla_tracking():
    """List active and historical SLA tracking records."""
    rows = SlaTracking.query.order_by(SlaTracking.id.desc()).limit(100).all()
    items = [serialize_sla_tracking(evaluate_sla_breach(r)) for r in rows]
    return success_response(data={"tracking": items}, status_code=200)


@sla_bp.get("/overview")
@require_permissions("sla:read")
def sla_overview():
    """Return SLA compliance summary and overdue counts."""
    rows = SlaTracking.query.all()
    evaluated = [evaluate_sla_breach(r) for r in rows]
    total = len(evaluated)
    breached = sum(1 for r in evaluated if r.is_response_breached or r.is_resolution_breached)
    active = sum(1 for r in evaluated if r.resolved_at is None)
    compliant = total - breached
    compliance_rate = round((compliant / total) * 100, 1) if total > 0 else 100.0

    return success_response(
        data={
            "total_tracked": total,
            "active_tracked": active,
            "breached_count": breached,
            "compliant_count": compliant,
            "compliance_rate_percent": compliance_rate,
            "is_elapsed_time_only": True,
        },
        status_code=200,
    )
