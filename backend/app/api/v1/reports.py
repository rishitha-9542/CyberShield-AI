"""REST API endpoints for enterprise reporting, CSV/PDF exports, and schedules."""

import csv
import io
import json

from flask import Blueprint, Response, g, request

from app.extensions import db
from app.models.reporting import ReportSchedule
from app.services.audit_service import record_audit_event
from app.services.reporting_service import (
    _ensure_source_access,
    create_report_schedule,
    export_report_csv,
    export_report_pdf,
    generate_report,
    get_authorized_report,
    list_reports,
    list_schedules,
    serialize_report,
)
from app.tasks.report_tasks import dispatch_scheduled_report
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

reports_bp = Blueprint("reports", __name__, url_prefix="/reports")


@reports_bp.route("", methods=["GET"])
@require_permissions("reports:read")
def list_reports_endpoint():
    return success_response({"items": list_reports(g.current_user)})


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


@reports_bp.route("/export", methods=["GET"])
@require_permissions("reports:read")
def export_reports_catalog_endpoint():
    """Export authorized enterprise reports catalog as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("format must be csv or json", "VALIDATION_ERROR", 400)

    items = list_reports(g.current_user)
    record_audit_event(
        event_type="reports.catalog.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="enterprise_report",
        details={"format": export_format, "count": len(items)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"items": items, "count": len(items)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=enterprise-reports.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "title", "report_type", "status", "generated_at"])
    for item in items:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("title")),
                _safe_csv_cell(item.get("report_type")),
                _safe_csv_cell(item.get("status")),
                _safe_csv_cell(item.get("generated_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=enterprise-reports.csv"},
    )


@reports_bp.route("/generate", methods=["POST"])
@require_permissions("reports:write")
def generate_report_endpoint():
    payload = request.get_json(silent=True) or {}
    try:
        report = generate_report(payload, g.current_user)
        return success_response(serialize_report(report), status_code=201)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@reports_bp.route("/<int:report_id>", methods=["GET"])
@require_permissions("reports:read")
def get_report_endpoint(report_id: int):
    try:
        report = get_authorized_report(report_id, g.current_user)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    if not report:
        return error_response("Report not found", "NOT_FOUND", 404)
    return success_response(serialize_report(report))


@reports_bp.route("/<int:report_id>/export", methods=["GET"])
@require_permissions("reports:read")
def export_report_endpoint(report_id: int):
    try:
        report = get_authorized_report(report_id, g.current_user)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    if not report:
        return error_response("Report not found", "NOT_FOUND", 404)

    fmt = str(request.args.get("format") or "csv").strip().lower()
    if fmt == "csv":
        data = export_report_csv(report)
        return Response(
            data,
            mimetype="text/csv",
            headers={"Content-Disposition": f'attachment; filename="report-{report.id}.csv"'},
        )
    if fmt == "pdf":
        data = export_report_pdf(report)
        return Response(
            data,
            mimetype="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="report-{report.id}.pdf"'},
        )
    return error_response("format must be csv or pdf", "VALIDATION_ERROR", 400)


@reports_bp.route("/schedules", methods=["GET"])
@require_permissions("reports:read")
def list_schedules_endpoint():
    return success_response({"items": list_schedules(g.current_user)})


@reports_bp.route("/schedules", methods=["POST"])
@require_permissions("reports:write")
def create_schedule_endpoint():
    payload = request.get_json(silent=True) or {}
    try:
        sched = create_report_schedule(payload, g.current_user)
        return success_response(
            {
                "id": sched.id,
                "name": sched.name,
                "report_type": sched.report_type,
                "cron_expression": sched.cron_expression,
                "export_format": sched.export_format,
            },
            status_code=201,
        )
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@reports_bp.route("/schedules/<int:schedule_id>/run", methods=["POST"])
@require_permissions("reports:write")
def run_schedule_endpoint(schedule_id: int):
    sched = db.session.get(ReportSchedule, schedule_id)
    if not sched:
        return error_response("Report schedule not found", "NOT_FOUND", 404)
    if sched.source_id is not None:
        try:
            _ensure_source_access(g.current_user, sched.source_id)
        except PermissionError as exc:
            return error_response(str(exc), "FORBIDDEN", 403)
    result = dispatch_scheduled_report(schedule_id, g.current_user.id)
    return success_response(result, status_code=200)
