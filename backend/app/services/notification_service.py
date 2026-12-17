"""In-app notification service with duplicate prevention and preference checks."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.soc import Notification, NotificationPreference


def get_or_create_preferences(user_id: int) -> NotificationPreference:
    """Retrieve or initialize default notification preferences for a user."""
    pref = NotificationPreference.query.filter_by(user_id=user_id).first()
    if not pref:
        pref = NotificationPreference(user_id=user_id)
        db.session.add(pref)
        db.session.commit()
    return pref


def _preference_allows(pref: NotificationPreference, event_type: str) -> bool:
    if not pref.in_app_enabled:
        return False
    if event_type in ("incident.critical", "incident.high") and not pref.notify_on_critical:
        return False
    if event_type in ("incident.assigned", "case.assigned") and not pref.notify_on_assignment:
        return False
    if event_type in ("incident.status_changed", "incident.resolved", "incident.reopened"):
        return pref.notify_on_status_change
    if event_type in ("investigation.note", "case.comment") and not pref.notify_on_comments:
        return False
    if event_type in ("sla.breach", "case.due_soon") and not pref.notify_on_sla_breach:
        return False
    return True


def create_in_app_notification(
    user_id: int,
    event_type: str,
    title: str,
    message: str,
    dedup_key: str,
    resource_type: str | None = None,
    resource_id: int | None = None,
) -> Notification | None:
    """Persist an in-app notification if user preferences allow and dedup_key is unseen."""
    pref = get_or_create_preferences(user_id)
    if not _preference_allows(pref, event_type):
        return None

    if Notification.query.filter_by(user_id=user_id, dedup_key=dedup_key).first():
        return None

    notif = Notification(
        user_id=user_id,
        event_type=event_type,
        title=title[:255],
        message=message,
        resource_type=resource_type,
        resource_id=resource_id,
        dedup_key=dedup_key[:128],
    )
    try:
        db.session.add(notif)
        db.session.commit()
        return notif
    except IntegrityError:
        db.session.rollback()
        return None


def serialize_notification(notif: Notification) -> dict[str, Any]:
    """Serialize a Notification record."""
    return {
        "id": notif.id,
        "notification_uuid": notif.notification_uuid,
        "user_id": notif.user_id,
        "event_type": notif.event_type,
        "title": notif.title,
        "message": notif.message,
        "resource_type": notif.resource_type,
        "resource_id": notif.resource_id,
        "is_read": notif.is_read,
        "read_at": notif.read_at.isoformat() if notif.read_at else None,
        "created_at": notif.created_at.isoformat() if notif.created_at else None,
    }


def serialize_preferences(pref: NotificationPreference) -> dict[str, Any]:
    """Serialize NotificationPreference."""
    return {
        "user_id": pref.user_id,
        "in_app_enabled": pref.in_app_enabled,
        "notify_on_critical": pref.notify_on_critical,
        "notify_on_assignment": pref.notify_on_assignment,
        "notify_on_status_change": pref.notify_on_status_change,
        "notify_on_comments": pref.notify_on_comments,
        "notify_on_sla_breach": pref.notify_on_sla_breach,
    }


def mark_notification_read(notif: Notification) -> Notification:
    """Mark a single notification as read."""
    if not notif.is_read:
        notif.is_read = True
        notif.read_at = datetime.now(timezone.utc)
        db.session.commit()
    return notif


def mark_all_notifications_read(user_id: int) -> int:
    """Mark all unread notifications for a user as read."""
    now = datetime.now(timezone.utc)
    updated = Notification.query.filter_by(user_id=user_id, is_read=False).update(
        {"is_read": True, "read_at": now}
    )
    db.session.commit()
    return int(updated)
