"""REST API endpoints for vulnerability inventory, prioritization, imports, and exceptions."""

import csv
import io
import json

from flask import Blueprint, Response, g, request

from app.services.audit_service import record_audit_event

from app.services.vulnerability_service import (
    add_vulnerability_asset,
    create_vulnerability,
    get_authorized_vulnerability,
    import_vulnerabilities,
    list_vulnerabilities,
    request_vulnerability_exception,
    review_vulnerability_exception,
    serialize_exception,
    serialize_vulnerability,
    update_vulnerability,
)
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

vulnerabilities_bp = Blueprint("vulnerabilities", __name__, url_prefix="/vulnerabilities")


@vulnerabilities_bp.route("", methods=["GET"])
@require_permissions("vuln:read")
def list_vulns_endpoint():
    """List authorized vulnerabilities with filtering and pagination."""
    filters = {
        "severity": request.args.get("severity"),
        "status": request.args.get("status"),
        "search": request.args.get("search"),
        "page": request.args.get("page", 1),
        "per_page": request.args.get("per_page", 20),
    }
    try:
        result = list_vulnerabilities(g.current_user, filters)
        return success_response(result)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


@vulnerabilities_bp.route("/export", methods=["GET"])
@require_permissions("vuln:read")
def export_vulns_endpoint():
    """Export authorized vulnerabilities as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("format must be csv or json", "VALIDATION_ERROR", 400)

    filters = {
        "severity": request.args.get("severity"),
        "status": request.args.get("status"),
        "search": request.args.get("search"),
        "page": 1,
        "per_page": min(1000, max(1, request.args.get("limit", 500, type=int))),
    }
    try:
        result = list_vulnerabilities(g.current_user, filters)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)

    items = result.get("items", [])
    record_audit_event(
        event_type="vulnerabilities.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="vulnerability",
        details={"format": export_format, "count": len(items)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"vulnerabilities": items, "count": len(items)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=vulnerabilities.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "cve_id", "title", "severity", "cvss_score", "priority_score", "status"]
    )
    for item in items:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("cve_id")),
                _safe_csv_cell(item.get("title")),
                _safe_csv_cell(item.get("severity")),
                _safe_csv_cell(item.get("cvss_score")),
                _safe_csv_cell(item.get("priority_score")),
                _safe_csv_cell(item.get("status")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=vulnerabilities.csv"},
    )


@vulnerabilities_bp.route("/summary", methods=["GET"])
@require_permissions("vuln:read")
def vulnerabilities_summary_endpoint():
    """Return RBAC-scoped vulnerability posture and exposure summary."""
    from app.services.vulnerability_service import get_vulnerability_summary

    return success_response(get_vulnerability_summary(g.current_user), status_code=200)


@vulnerabilities_bp.route("", methods=["POST"])
@require_permissions("vuln:write")
def create_vuln_endpoint():
    """Create a validated vulnerability record."""
    payload = request.get_json(silent=True) or {}
    try:
        vuln = create_vulnerability(payload, g.current_user)
        return success_response(
            serialize_vulnerability(vuln, include_details=True), status_code=201
        )
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@vulnerabilities_bp.route("/import", methods=["POST"])
@require_permissions("vuln:write")
def import_vulns_endpoint():
    """Import authorized vulnerability records with validation and CVE deduplication."""
    payload = request.get_json(silent=True) or {}
    records = payload.get("records") if isinstance(payload, dict) else payload
    try:
        summary = import_vulnerabilities(records, g.current_user)
        return success_response(summary, status_code=200)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@vulnerabilities_bp.route("/<int:vuln_id>", methods=["GET"])
@require_permissions("vuln:read")
def get_vuln_endpoint(vuln_id: int):
    """Retrieve a vulnerability with affected assets, references, and exceptions."""
    try:
        vuln = get_authorized_vulnerability(vuln_id, g.current_user)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    if not vuln:
        return error_response("Vulnerability not found", "NOT_FOUND", 404)
    return success_response(serialize_vulnerability(vuln, include_details=True))


@vulnerabilities_bp.route("/<int:vuln_id>", methods=["PATCH"])
@require_permissions("vuln:write")
def update_vuln_endpoint(vuln_id: int):
    """Update vulnerability metadata or status and recalculate priority."""
    try:
        vuln = get_authorized_vulnerability(vuln_id, g.current_user)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    if not vuln:
        return error_response("Vulnerability not found", "NOT_FOUND", 404)
    payload = request.get_json(silent=True) or {}
    try:
        updated = update_vulnerability(vuln, payload, g.current_user)
        return success_response(serialize_vulnerability(updated, include_details=True))
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@vulnerabilities_bp.route("/<int:vuln_id>/assets", methods=["POST"])
@require_permissions("vuln:write")
def add_vuln_asset_endpoint(vuln_id: int):
    """Associate an affected authorized asset with a vulnerability."""
    try:
        vuln = get_authorized_vulnerability(vuln_id, g.current_user)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    if not vuln:
        return error_response("Vulnerability not found", "NOT_FOUND", 404)
    payload = request.get_json(silent=True) or {}
    try:
        asset = add_vulnerability_asset(vuln, payload, g.current_user)
        return success_response(
            {
                "id": asset.id,
                "vulnerability_id": asset.vulnerability_id,
                "asset_identifier": asset.asset_identifier,
                "criticality": asset.criticality,
                "status": asset.status,
                "priority_score": vuln.priority_score,
            },
            status_code=201,
        )
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@vulnerabilities_bp.route("/<int:vuln_id>/exceptions", methods=["POST"])
@require_permissions("vuln:write")
def request_exception_endpoint(vuln_id: int):
    """Submit a risk acceptance or compensating-control exception request."""
    try:
        vuln = get_authorized_vulnerability(vuln_id, g.current_user)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    if not vuln:
        return error_response("Vulnerability not found", "NOT_FOUND", 404)
    payload = request.get_json(silent=True) or {}
    try:
        exc_record = request_vulnerability_exception(vuln, payload, g.current_user)
        return success_response(serialize_exception(exc_record), status_code=201)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@vulnerabilities_bp.route("/exceptions/<int:exc_id>/review", methods=["PATCH"])
@require_permissions("remediation:approve")
def review_exception_endpoint(exc_id: int):
    """Approve or reject a pending vulnerability exception."""
    payload = request.get_json(silent=True) or {}
    decision = payload.get("decision")
    try:
        exc_record = review_vulnerability_exception(exc_id, decision, g.current_user)
        return success_response(serialize_exception(exc_record))
    except LookupError as exc:
        return error_response(str(exc), "NOT_FOUND", 404)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)
