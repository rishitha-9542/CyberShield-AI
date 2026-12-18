"""In-app notifications and user preference REST API endpoints."""

import csv
import io
import json

from flask import Blueprint, Response, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.soc import Notification
from app.schemas.soc import UpdateNotificationPrefsSchema
from app.services.audit_service import record_audit_event
from app.services.notification_service import (
    get_or_create_preferences,
    mark_all_notifications_read,
    mark_notification_read,
    serialize_notification,
    serialize_preferences,
)
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

notifications_bp = Blueprint("notifications", __name__, url_prefix="/notifications")


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _build_user_notifications_query():
    """Build ownership-scoped Notification query for the authenticated user."""
    unread_only = request.args.get("unread_only", "false").lower() == "true"
    query = Notification.query.filter_by(user_id=g.current_user.id)
    if unread_only:
        query = query.filter(Notification.is_read.is_(False))
    return query.order_by(Notification.id.desc())


@notifications_bp.get("")
@require_permissions("notifications:read")
def list_notifications():
    """List current user's notifications and unread count."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    query = _build_user_notifications_query()

    unread_count = Notification.query.filter_by(user_id=g.current_user.id, is_read=False).count()
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={
            "notifications": [serialize_notification(n) for n in pagination.items],
            "unread_count": unread_count,
        },
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@notifications_bp.get("/summary")
@require_permissions("notifications:read")
def notifications_summary():
    """Return user-scoped notification counts and unread breakdown by event type."""
    rows = Notification.query.filter_by(user_id=g.current_user.id).all()
    unread_count = 0
    unread_by_event_type: dict[str, int] = {}
    by_resource_type: dict[str, int] = {}

    for item in rows:
        rtype = (item.resource_type or "general").lower()
        by_resource_type[rtype] = by_resource_type.get(rtype, 0) + 1
        if not item.is_read:
            unread_count += 1
            etype = (item.event_type or "unknown").lower()
            unread_by_event_type[etype] = unread_by_event_type.get(etype, 0) + 1

    return success_response(
        data={
            "total_notifications": len(rows),
            "unread_count": unread_count,
            "read_count": len(rows) - unread_count,
            "unread_by_event_type": unread_by_event_type,
            "by_resource_type": by_resource_type,
        },
        status_code=200,
    )


@notifications_bp.get("/export")
@require_permissions("notifications:read")
def export_notifications():
    """Export current user's notifications as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    rows = _build_user_notifications_query().limit(limit).all()
    serialized = [serialize_notification(n) for n in rows]

    record_audit_event(
        event_type="notifications.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="notification",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"notifications": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=notifications.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "event_type",
            "title",
            "message",
            "resource_type",
            "resource_id",
            "is_read",
            "created_at",
        ]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("event_type")),
                _safe_csv_cell(item.get("title")),
                _safe_csv_cell(item.get("message")),
                _safe_csv_cell(item.get("resource_type")),
                _safe_csv_cell(item.get("resource_id")),
                _safe_csv_cell(item.get("is_read")),
                _safe_csv_cell(item.get("created_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=notifications.csv"},
    )


@notifications_bp.patch("/<int:notification_id>/read")
@require_permissions("notifications:write")
def read_notification(notification_id: int):
    """Mark an individual notification as read (ownership enforced)."""
    notif = db.session.get(Notification, notification_id)
    if not notif:
        return error_response("NOT_FOUND", "Notification not found", 404)
    if notif.user_id != g.current_user.id:
        return error_response("FORBIDDEN", "Not authorized to modify this notification", 403)

    mark_notification_read(notif)
    return success_response(data={"notification": serialize_notification(notif)}, status_code=200)


@notifications_bp.post("/read-all")
@require_permissions("notifications:write")
def read_all_notifications():
    """Mark all unread notifications for the current user as read."""
    count = mark_all_notifications_read(g.current_user.id)
    return success_response(data={"marked_read": count}, status_code=200)


@notifications_bp.get("/preferences")
@require_permissions("notifications:read")
def get_preferences():
    """Get current user's notification preferences."""
    pref = get_or_create_preferences(g.current_user.id)
    return success_response(data={"preferences": serialize_preferences(pref)}, status_code=200)


@notifications_bp.patch("/preferences")
@require_permissions("notifications:write")
def update_preferences():
    """Update current user's notification preferences."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateNotificationPrefsSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    pref = get_or_create_preferences(g.current_user.id)
    for field in (
        "in_app_enabled",
        "notify_on_critical",
        "notify_on_assignment",
        "notify_on_status_change",
        "notify_on_comments",
        "notify_on_sla_breach",
    ):
        if data.get(field) is not None:
            setattr(pref, field, data[field])

    db.session.commit()
    return success_response(data={"preferences": serialize_preferences(pref)}, status_code=200)
