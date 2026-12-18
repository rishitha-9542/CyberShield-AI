"""Detection Rule CRUD and Detection Results API endpoints."""

import csv
import io
import json

from flask import Blueprint, Response, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.detection import DetectionResult, DetectionRule
from app.schemas.detection import CreateRuleSchema, RuleDefinitionSchema, UpdateRuleSchema
from app.services.audit_service import record_audit_event
from app.services.detection_engine import get_mitre_attack_coverage, simulate_rule_conditions
from app.services.ingestion_service import get_accessible_source_ids
from app.services.rule_seed import seed_default_detection_rules
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

rules_bp = Blueprint("rules", __name__, url_prefix="/rules")


def _serialize_rule(rule: DetectionRule) -> dict:
    return {
        "id": rule.id,
        "name": rule.name,
        "description": rule.description,
        "category": rule.category,
        "severity": rule.severity,
        "rule_type": rule.rule_type,
        "is_enabled": rule.is_enabled,
        "is_system": rule.is_system,
        "mitre_tactic": rule.mitre_tactic,
        "mitre_technique": rule.mitre_technique,
        "confidence": rule.confidence,
        "condition_json": rule.condition_json or {},
        "created_by": rule.created_by,
        "created_at": rule.created_at.isoformat() if rule.created_at else None,
        "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
    }


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _build_filtered_rules_query():
    """Build filter-applied DetectionRule query."""
    query = DetectionRule.query
    if category := request.args.get("category", type=str):
        query = query.filter(DetectionRule.category == category)
    if severity := request.args.get("severity", type=str):
        query = query.filter(DetectionRule.severity == severity.lower())
    if (enabled_raw := request.args.get("is_enabled", type=str)) is not None:
        query = query.filter(DetectionRule.is_enabled.is_(enabled_raw.lower() == "true"))
    return query.order_by(DetectionRule.id.desc())


@rules_bp.get("")
@require_permissions("rules:read")
def list_rules():
    """List detection rules with optional category, severity, or enabled filter."""
    seed_default_detection_rules()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    query = _build_filtered_rules_query()

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={"rules": [_serialize_rule(r) for r in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@rules_bp.get("/summary")
@require_permissions("rules:read")
def rules_summary():
    """Return detection rule inventory, coverage breakdowns, and RBAC-scoped result counts."""
    rules = _build_filtered_rules_query().all()
    enabled_rules = 0
    system_rules = 0
    by_severity: dict[str, int] = {}
    by_category: dict[str, int] = {}
    by_rule_type: dict[str, int] = {}

    for rule in rules:
        if rule.is_enabled:
            enabled_rules += 1
        if rule.is_system:
            system_rules += 1
        sev = (rule.severity or "unknown").lower()
        cat = (rule.category or "unknown").lower()
        rtype = (rule.rule_type or "unknown").lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_category[cat] = by_category.get(cat, 0) + 1
        by_rule_type[rtype] = by_rule_type.get(rtype, 0) + 1

    result_query = DetectionResult.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        result_query = result_query.filter(DetectionResult.source_id.in_(accessible_ids))

    return success_response(
        data={
            "total_rules": len(rules),
            "enabled_rules": enabled_rules,
            "disabled_rules": len(rules) - enabled_rules,
            "system_rules": system_rules,
            "custom_rules": len(rules) - system_rules,
            "by_severity": by_severity,
            "by_category": by_category,
            "by_rule_type": by_rule_type,
            "total_detection_results": result_query.count(),
        },
        status_code=200,
    )


@rules_bp.get("/export")
@require_permissions("rules:read")
def export_rules():
    """Export detection rules as CSV or JSON."""
    seed_default_detection_rules()
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    rules = _build_filtered_rules_query().limit(limit).all()
    serialized = [_serialize_rule(r) for r in rules]

    record_audit_event(
        event_type="rules.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="detection_rule",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"rules": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=detection-rules.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "name",
            "category",
            "severity",
            "rule_type",
            "is_enabled",
            "mitre_tactic",
            "mitre_technique",
            "confidence",
        ]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("name")),
                _safe_csv_cell(item.get("category")),
                _safe_csv_cell(item.get("severity")),
                _safe_csv_cell(item.get("rule_type")),
                _safe_csv_cell(item.get("is_enabled")),
                _safe_csv_cell(item.get("mitre_tactic")),
                _safe_csv_cell(item.get("mitre_technique")),
                _safe_csv_cell(item.get("confidence")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=detection-rules.csv"},
    )


@rules_bp.post("")
@require_permissions("rules:write")
def create_rule():
    """Create a validated detection rule."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateRuleSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    name = data["name"].strip()
    if DetectionRule.query.filter_by(name=name).first():
        return error_response("CONFLICT", "A detection rule with that name already exists", 409)

    rule = DetectionRule(
        name=name,
        description=data.get("description", "").strip(),
        category=data["category"].strip(),
        severity=data["severity"],
        rule_type=data["rule_type"],
        is_enabled=data["is_enabled"],
        is_system=False,
        mitre_tactic=data.get("mitre_tactic"),
        mitre_technique=data.get("mitre_technique"),
        confidence=data["confidence"],
        condition_json=data["condition_json"],
        created_by=g.current_user.id,
    )
    db.session.add(rule)
    db.session.commit()

    record_audit_event(
        event_type="rule.created",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="detection_rule",
        resource_id=rule.id,
        details={"name": rule.name, "rule_type": rule.rule_type, "severity": rule.severity},
    )
    return success_response(data={"rule": _serialize_rule(rule)}, status_code=201)


@rules_bp.get("/<int:rule_id>")
@require_permissions("rules:read")
def get_rule(rule_id: int):
    """Retrieve a single detection rule."""
    rule = db.session.get(DetectionRule, rule_id)
    if not rule:
        return error_response("NOT_FOUND", "Detection rule not found", 404)
    return success_response(data={"rule": _serialize_rule(rule)}, status_code=200)


@rules_bp.patch("/<int:rule_id>")
@require_permissions("rules:write")
def update_rule(rule_id: int):
    """Update or enable/disable a detection rule."""
    rule = db.session.get(DetectionRule, rule_id)
    if not rule:
        return error_response("NOT_FOUND", "Detection rule not found", 404)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateRuleSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    if data.get("description") is not None:
        rule.description = data["description"].strip()
    if data.get("category") is not None:
        rule.category = data["category"].strip()
    if data.get("severity") is not None:
        rule.severity = data["severity"]
    if data.get("is_enabled") is not None:
        rule.is_enabled = data["is_enabled"]
    if data.get("confidence") is not None:
        rule.confidence = data["confidence"]
    if data.get("condition_json") is not None:
        rule.condition_json = data["condition_json"]

    db.session.commit()
    record_audit_event(
        event_type="rule.updated",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="detection_rule",
        resource_id=rule.id,
        details={"is_enabled": rule.is_enabled, "severity": rule.severity},
    )
    return success_response(data={"rule": _serialize_rule(rule)}, status_code=200)


@rules_bp.delete("/<int:rule_id>")
@require_permissions("rules:write")
def delete_rule(rule_id: int):
    """Delete a custom detection rule (system rules are disabled instead)."""
    rule = db.session.get(DetectionRule, rule_id)
    if not rule:
        return error_response("NOT_FOUND", "Detection rule not found", 404)

    if rule.is_system:
        rule.is_enabled = False
        db.session.commit()
        action = "rule.disabled"
    else:
        db.session.delete(rule)
        db.session.commit()
        action = "rule.deleted"

    record_audit_event(
        event_type=action,
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="detection_rule",
        resource_id=rule_id,
    )
    return success_response(data={"deleted": not rule.is_system, "id": rule_id}, status_code=200)


def _serialize_detection_result(r: DetectionResult) -> dict:
    return {
        "id": r.id,
        "result_uuid": r.result_uuid,
        "rule_id": r.rule_id,
        "rule_name": r.rule.name if r.rule else None,
        "event_id": r.event_id,
        "source_id": r.source_id,
        "batch_id": r.batch_id,
        "status": r.status,
        "evidence_json": r.evidence_json or {},
        "evaluated_at": r.evaluated_at.isoformat() if r.evaluated_at else None,
    }


def _build_detection_results_query():
    """Build RBAC-scoped DetectionResult query."""
    rule_id = request.args.get("rule_id", type=int)
    query = DetectionResult.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        query = query.filter(DetectionResult.source_id.in_(accessible_ids))
    if rule_id:
        query = query.filter(DetectionResult.rule_id == rule_id)
    return query.order_by(DetectionResult.id.desc())


@rules_bp.get("/results")
@require_permissions("rules:read")
def list_detection_results():
    """List detection results scoped to user's accessible log sources."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    query = _build_detection_results_query()

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={"results": [_serialize_detection_result(r) for r in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@rules_bp.get("/results/export")
@require_permissions("rules:read")
def export_detection_results():
    """Export authorized detection results as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    items = _build_detection_results_query().limit(limit).all()
    serialized = [_serialize_detection_result(r) for r in items]

    record_audit_event(
        event_type="detections.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="detection_result",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"results": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=detection-results.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "rule_id", "rule_name", "event_id", "source_id", "status", "evaluated_at"]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("rule_id")),
                _safe_csv_cell(item.get("rule_name")),
                _safe_csv_cell(item.get("event_id")),
                _safe_csv_cell(item.get("source_id")),
                _safe_csv_cell(item.get("status")),
                _safe_csv_cell(item.get("evaluated_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=detection-results.csv"},
    )


@rules_bp.post("/simulate")
@require_permissions("rules:write")
def simulate_rule_endpoint():
    """Dry-run a rule condition against recent authorized events without creating alerts."""
    payload = request.get_json(silent=True) or {}
    raw_cond = payload.get("condition_json")
    if not isinstance(raw_cond, dict):
        return error_response("condition_json object is required", "VALIDATION_ERROR", 400)
    try:
        validated = RuleDefinitionSchema().load(raw_cond)
    except ValidationError as exc:
        return error_response("Invalid rule condition", "VALIDATION_ERROR", 400, exc.messages)

    source_id = payload.get("source_id")
    limit = payload.get("limit", 100)
    accessible_ids = get_accessible_source_ids(g.current_user)
    try:
        result = simulate_rule_conditions(
            validated,
            accessible_source_ids=accessible_ids,
            source_id=int(source_id) if source_id is not None else None,
            limit=int(limit),
        )
        return success_response(data=result, status_code=200)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except (TypeError, ValueError) as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@rules_bp.get("/mitre-coverage")
@require_permissions("rules:read")
def mitre_coverage_endpoint():
    """Return detection rule coverage grouped by MITRE ATT&CK tactic and technique."""
    return success_response(data=get_mitre_attack_coverage(), status_code=200)
