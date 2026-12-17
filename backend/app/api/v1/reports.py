"""REST API endpoints for enterprise reporting, CSV/PDF exports, and schedules."""

from flask import Blueprint, Response, g, request

from app.extensions import db
from app.models.reporting import ReportSchedule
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
