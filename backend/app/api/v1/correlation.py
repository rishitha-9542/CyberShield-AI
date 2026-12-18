"""Cross-Source Event Correlation & Enrichment REST API endpoints."""

import csv
import io
import json

from flask import Blueprint, Response, g, request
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


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _get_accessible_groups():
    """Return RBAC-scoped CorrelationGroup records."""
    accessible_ids = get_accessible_source_ids(g.current_user)
    groups = CorrelationGroup.query.order_by(
        CorrelationGroup.enriched_risk_score.desc(), CorrelationGroup.id.desc()
    ).all()

    if accessible_ids is not None:
        acc_set = set(accessible_ids)
        groups = [g_item for g_item in groups if set(g_item.source_ids or []).issubset(acc_set)]
    return groups


@correlation_bp.get("/groups")
@require_permissions("rules:read")
def list_correlation_groups():
    """List correlation groups scoped to the user's accessible log sources."""
    groups = _get_accessible_groups()
    return success_response(
        data={"groups": [serialize_correlation_group(grp) for grp in groups]},
        status_code=200,
    )


@correlation_bp.get("/groups/export")
@require_permissions("rules:read")
def export_correlation_groups():
    """Export authorized correlation groups as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    groups = _get_accessible_groups()[:limit]
    serialized = [serialize_correlation_group(grp) for grp in groups]

    record_audit_event(
        event_type="correlation.groups.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="correlation_group",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"groups": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=correlation-groups.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "group_key",
            "severity",
            "enriched_risk_score",
            "distinct_sources_count",
            "event_count",
        ]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("group_key")),
                _safe_csv_cell(item.get("severity")),
                _safe_csv_cell(item.get("enriched_risk_score")),
                _safe_csv_cell(item.get("distinct_sources_count")),
                _safe_csv_cell(item.get("event_count")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=correlation-groups.csv"},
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


@correlation_bp.get("/summary")
@require_permissions("rules:read")
def correlation_summary():
    """Return RBAC-scoped cross-source correlation rules and group enrichment summary."""
    rules = CorrelationRule.query.all()
    enabled_rules = sum(1 for r in rules if r.is_enabled)

    accessible_ids = get_accessible_source_ids(g.current_user)
    groups = CorrelationGroup.query.all()
    if accessible_ids is not None:
        allowed_set = set(accessible_ids)
        groups = [g_item for g_item in groups if set(g_item.source_ids or []).issubset(allowed_set)]

    by_entity_field: dict[str, int] = {}
    total_correlated_events = 0
    total_ioc_matches = 0
    high_risk_groups = 0

    for grp in groups:
        field_key = (grp.entity_field or "unknown").lower()
        by_entity_field[field_key] = by_entity_field.get(field_key, 0) + 1
        total_correlated_events += int(grp.event_count or 0)
        total_ioc_matches += int(grp.ioc_match_count or 0)
        if float(grp.enriched_risk_score or 0.0) >= 70.0:
            high_risk_groups += 1

    return success_response(
        data={
            "total_rules": len(rules),
            "enabled_rules": enabled_rules,
            "total_groups": len(groups),
            "high_risk_groups": high_risk_groups,
            "total_correlated_events": total_correlated_events,
            "total_ioc_matches": total_ioc_matches,
            "by_entity_field": by_entity_field,
        },
        status_code=200,
    )
