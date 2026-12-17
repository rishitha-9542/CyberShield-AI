"""In-app notifications and user preference REST API endpoints."""

from flask import Blueprint, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.soc import Notification
from app.schemas.soc import UpdateNotificationPrefsSchema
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


@notifications_bp.get("")
@require_permissions("notifications:read")
def list_notifications():
    """List current user's notifications and unread count."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    unread_only = request.args.get("unread_only", "false").lower() == "true"

    query = Notification.query.filter_by(user_id=g.current_user.id)
    if unread_only:
        query = query.filter(Notification.is_read.is_(False))

    unread_count = Notification.query.filter_by(user_id=g.current_user.id, is_read=False).count()
    pagination = query.order_by(Notification.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return success_response(
        data={
            "notifications": [serialize_notification(n) for n in pagination.items],
            "unread_count": unread_count,
        },
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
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
