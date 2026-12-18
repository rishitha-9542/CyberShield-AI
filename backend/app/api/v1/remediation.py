"""REST API endpoints for remediation tasks, risk acceptances, and asset risk profiles."""

import csv
import io
import json

from flask import Blueprint, Response, g, request

from app.services.audit_service import record_audit_event

from app.services.remediation_service import (
    calculate_asset_risk_profile,
    create_remediation_task,
    create_risk_acceptance,
    get_authorized_task,
    list_asset_risk_profiles,
    list_remediation_tasks,
    list_risk_acceptances,
    review_risk_acceptance,
    serialize_asset_risk,
    serialize_risk_acceptance,
    serialize_task,
    update_remediation_task,
    verify_and_close_task,
)
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

remediation_bp = Blueprint("remediation", __name__)


@remediation_bp.route("/remediation/tasks", methods=["GET"])
@require_permissions("remediation:read")
def list_tasks_endpoint():
    filters = {
        "status": request.args.get("status"),
        "priority": request.args.get("priority"),
        "overdue": request.args.get("overdue"),
        "page": request.args.get("page", 1),
        "per_page": request.args.get("per_page", 20),
    }
    try:
        return success_response(list_remediation_tasks(g.current_user, filters))
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


@remediation_bp.route("/remediation/tasks/export", methods=["GET"])
@require_permissions("remediation:read")
def export_tasks_endpoint():
    """Export authorized remediation tasks as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("format must be csv or json", "VALIDATION_ERROR", 400)

    filters = {
        "status": request.args.get("status"),
        "priority": request.args.get("priority"),
        "overdue": request.args.get("overdue"),
        "page": 1,
        "per_page": min(1000, max(1, request.args.get("limit", 500, type=int))),
    }
    try:
        result = list_remediation_tasks(g.current_user, filters)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)

    items = result.get("items", [])
    record_audit_event(
        event_type="remediation.tasks.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="remediation_task",
        details={"format": export_format, "count": len(items)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"tasks": items, "count": len(items)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=remediation-tasks.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "title", "asset_identifier", "priority", "status", "due_date", "is_overdue"]
    )
    for item in items:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("title")),
                _safe_csv_cell(item.get("asset_identifier")),
                _safe_csv_cell(item.get("priority")),
                _safe_csv_cell(item.get("status")),
                _safe_csv_cell(item.get("due_date")),
                _safe_csv_cell(item.get("is_overdue")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=remediation-tasks.csv"},
    )


@remediation_bp.route("/remediation/tasks", methods=["POST"])
@require_permissions("remediation:write")
def create_task_endpoint():
    payload = request.get_json(silent=True) or {}
    try:
        task = create_remediation_task(payload, g.current_user)
        return success_response(serialize_task(task, include_history=True), status_code=201)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@remediation_bp.route("/remediation/tasks/<int:task_id>", methods=["GET"])
@require_permissions("remediation:read")
def get_task_endpoint(task_id: int):
    try:
        task = get_authorized_task(task_id, g.current_user)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    if not task:
        return error_response("Remediation task not found", "NOT_FOUND", 404)
    return success_response(serialize_task(task, include_history=True))


@remediation_bp.route("/remediation/tasks/<int:task_id>", methods=["PATCH"])
@require_permissions("remediation:write")
def update_task_endpoint(task_id: int):
    try:
        task = get_authorized_task(task_id, g.current_user)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    if not task:
        return error_response("Remediation task not found", "NOT_FOUND", 404)
    payload = request.get_json(silent=True) or {}
    try:
        updated = update_remediation_task(task, payload, g.current_user)
        return success_response(serialize_task(updated, include_history=True))
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@remediation_bp.route("/remediation/tasks/<int:task_id>/verify", methods=["POST"])
@require_permissions("remediation:approve")
def verify_task_endpoint(task_id: int):
    try:
        task = get_authorized_task(task_id, g.current_user)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    if not task:
        return error_response("Remediation task not found", "NOT_FOUND", 404)
    payload = request.get_json(silent=True) or {}
    try:
        closed = verify_and_close_task(
            task, payload.get("verification_evidence") or "", g.current_user
        )
        return success_response(serialize_task(closed, include_history=True))
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@remediation_bp.route("/remediation/risk-acceptances", methods=["GET"])
@require_permissions("remediation:read")
def list_risk_acceptances_endpoint():
    return success_response({"items": list_risk_acceptances(g.current_user)})


@remediation_bp.route("/remediation/risk-acceptances/export", methods=["GET"])
@require_permissions("remediation:read")
def export_risk_acceptances_endpoint():
    """Export authorized risk acceptances as formula-safe CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("format must be csv or json", "VALIDATION_ERROR", 400)

    items = list_risk_acceptances(g.current_user)
    record_audit_event(
        event_type="remediation.risk_acceptances.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="risk_acceptance",
        details={"format": export_format, "count": len(items)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"items": items, "count": len(items)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=risk-acceptances.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "title", "asset_identifier", "status", "justification", "expires_at"]
    )
    for item in items:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("title")),
                _safe_csv_cell(item.get("asset_identifier")),
                _safe_csv_cell(item.get("status")),
                _safe_csv_cell(item.get("justification")),
                _safe_csv_cell(item.get("expires_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=risk-acceptances.csv"},
    )


@remediation_bp.route("/remediation/risk-acceptances", methods=["POST"])
@require_permissions("remediation:write")
def create_risk_acceptance_endpoint():
    payload = request.get_json(silent=True) or {}
    try:
        ra = create_risk_acceptance(payload, g.current_user)
        return success_response(serialize_risk_acceptance(ra), status_code=201)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@remediation_bp.route("/remediation/risk-acceptances/<int:ra_id>/review", methods=["PATCH"])
@require_permissions("remediation:approve")
def review_risk_acceptance_endpoint(ra_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        ra = review_risk_acceptance(ra_id, payload.get("decision") or "", g.current_user)
        return success_response(serialize_risk_acceptance(ra))
    except LookupError as exc:
        return error_response(str(exc), "NOT_FOUND", 404)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@remediation_bp.route("/asset-risk", methods=["GET"])
@require_permissions("remediation:read")
def list_asset_risk_endpoint():
    return success_response({"items": list_asset_risk_profiles(g.current_user)})


@remediation_bp.route("/asset-risk/export", methods=["GET"])
@require_permissions("remediation:read")
def export_asset_risk_endpoint():
    """Export authorized asset risk profiles as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("format must be csv or json", "VALIDATION_ERROR", 400)

    items = list_asset_risk_profiles(g.current_user)
    record_audit_event(
        event_type="asset_risk.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="asset_risk_profile",
        details={"format": export_format, "count": len(items)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"items": items, "count": len(items)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=asset-risk.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "asset_identifier",
            "asset_type",
            "criticality",
            "risk_score",
            "risk_level",
            "open_vulnerabilities_count",
            "open_alerts_count",
            "open_incidents_count",
        ]
    )
    for item in items:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("asset_identifier")),
                _safe_csv_cell(item.get("asset_type")),
                _safe_csv_cell(item.get("criticality")),
                _safe_csv_cell(item.get("risk_score")),
                _safe_csv_cell(item.get("risk_level")),
                _safe_csv_cell(item.get("open_vulnerabilities_count")),
                _safe_csv_cell(item.get("open_alerts_count")),
                _safe_csv_cell(item.get("open_incidents_count")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=asset-risk.csv"},
    )


@remediation_bp.route("/asset-risk/calculate", methods=["POST"])
@require_permissions("remediation:write")
def calculate_asset_risk_endpoint():
    payload = request.get_json(silent=True) or {}
    try:
        profile = calculate_asset_risk_profile(
            asset_identifier=payload.get("asset_identifier") or "",
            user=g.current_user,
            criticality=payload.get("criticality") or "medium",
            asset_type=payload.get("asset_type") or "host",
            source_id=payload.get("source_id"),
        )
        return success_response(serialize_asset_risk(profile))
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)
