"""Cross-Source Event Correlation & Enrichment REST API endpoints."""

from flask import Blueprint, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.correlation import CorrelationEvidence, CorrelationGroup, CorrelationRule
from app.schemas.correlation import CreateCorrelationRuleSchema, RunCorrelationSchema
from app.services.audit_service import record_audit_event
from app.services.correlation_service import (
    run_cross_source_correlation,
    seed_default_correlation_rules,
    serialize_correlation_group,
)
from app.services.ingestion_service import get_accessible_source_ids
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

correlation_bp = Blueprint("correlation", __name__, url_prefix="/correlation")


@correlation_bp.get("/rules")
@require_permissions("rules:read")
def list_correlation_rules():
    """List cross-source correlation rules."""
    seed_default_correlation_rules()
    rules = CorrelationRule.query.order_by(CorrelationRule.id.desc()).all()
    return success_response(
        data={
            "rules": [
                {
                    "id": r.id,
                    "name": r.name,
                    "description": r.description,
                    "group_by_field": r.group_by_field,
                    "window_minutes": r.window_minutes,
                    "min_distinct_sources": r.min_distinct_sources,
                    "min_events": r.min_events,
                    "severity": r.severity,
                    "is_enabled": r.is_enabled,
                    "is_system": r.is_system,
                }
                for r in rules
            ]
        },
        status_code=200,
    )


@correlation_bp.post("/rules")
@require_permissions("rules:write")
def create_correlation_rule():
    """Create a custom cross-source correlation rule."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateCorrelationRuleSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    name = data["name"].strip()
    if CorrelationRule.query.filter_by(name=name).first():
        return error_response("CONFLICT", "Correlation rule with that name already exists", 409)

    rule = CorrelationRule(
        name=name,
        description=data.get("description", "").strip(),
        group_by_field=data["group_by_field"],
        window_minutes=data["window_minutes"],
        min_distinct_sources=data["min_distinct_sources"],
        min_events=data["min_events"],
        severity=data["severity"],
        is_enabled=data["is_enabled"],
        is_system=False,
        created_by=g.current_user.id,
    )
    db.session.add(rule)
    db.session.commit()
    record_audit_event(
        event_type="correlation.rule.created",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="correlation_rule",
        resource_id=rule.id,
    )
    return success_response(data={"rule": {"id": rule.id, "name": rule.name}}, status_code=201)


@correlation_bp.post("/run")
@require_permissions("rules:read")
def trigger_correlation():
    """Execute cross-source correlation over the user's authorized log sources."""
    payload = request.get_json(silent=True) or {}
    try:
        data = RunCorrelationSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    res = run_cross_source_correlation(g.current_user, window_hours=data["window_hours"])
    return success_response(data=res, status_code=200)


@correlation_bp.get("/groups")
@require_permissions("rules:read")
def list_correlation_groups():
    """List correlation groups scoped to the user's accessible log sources."""
    accessible_ids = get_accessible_source_ids(g.current_user)
    groups = CorrelationGroup.query.order_by(
        CorrelationGroup.enriched_risk_score.desc(), CorrelationGroup.id.desc()
    ).all()

    if accessible_ids is not None:
        acc_set = set(accessible_ids)
        groups = [g_item for g_item in groups if set(g_item.source_ids or []).issubset(acc_set)]

    return success_response(
        data={"groups": [serialize_correlation_group(grp) for grp in groups]},
        status_code=200,
    )


@correlation_bp.get("/groups/<int:group_id>")
@require_permissions("rules:read")
def get_correlation_group(group_id: int):
    """Retrieve a correlation group and its observed evidence timeline."""
    group = db.session.get(CorrelationGroup, group_id)
    if not group:
        return error_response("NOT_FOUND", "Correlation group not found", 404)

    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None and not set(group.source_ids or []).issubset(set(accessible_ids)):
        return error_response("FORBIDDEN", "Not authorized to access this correlation group", 403)

    evidences = CorrelationEvidence.query.filter_by(group_id=group.id).all()
    return success_response(
        data={
            "group": serialize_correlation_group(group),
            "evidence": [
                {
                    "id": e.id,
                    "evidence_kind": e.evidence_kind,
                    "reference_id": e.reference_id,
                    "source_id": e.source_id,
                    "summary": e.summary,
                    "is_observed": e.is_observed,
                }
                for e in evidences
            ],
        },
        status_code=200,
    )
