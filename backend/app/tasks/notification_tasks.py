"""Asynchronous Celery tasks for SOC notifications and SLA checks."""

from flask import current_app

from app.extensions import celery_app
from app.services.notification_service import create_in_app_notification


@celery_app.task(
    bind=True,
    name="cybershield.deliver_notification",
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=3,
    acks_late=True,
)
def deliver_notification_task(
    self,
    user_id: int,
    event_type: str,
    title: str,
    message: str,
    dedup_key: str,
    resource_type: str | None = None,
    resource_id: int | None = None,
) -> dict:
    """Deliver an in-app notification asynchronously with retry and dedup safety."""
    notif = create_in_app_notification(
        user_id=user_id,
        event_type=event_type,
        title=title,
        message=message,
        dedup_key=dedup_key,
        resource_type=resource_type,
        resource_id=resource_id,
    )
    return {"delivered": notif is not None, "notification_id": notif.id if notif else None}


def dispatch_notification(
    user_id: int,
    event_type: str,
    title: str,
    message: str,
    dedup_key: str,
    resource_type: str | None = None,
    resource_id: int | None = None,
) -> None:
    """Run notification delivery eagerly in tests or enqueue via Celery."""
    if current_app.config.get("CELERY_TASK_ALWAYS_EAGER"):
        create_in_app_notification(
            user_id=user_id,
            event_type=event_type,
            title=title,
            message=message,
            dedup_key=dedup_key,
            resource_type=resource_type,
            resource_id=resource_id,
        )
    else:  # pragma: no cover - requires live Celery broker
        deliver_notification_task.delay(
            user_id=user_id,
            event_type=event_type,
            title=title,
            message=message,
            dedup_key=dedup_key,
            resource_type=resource_type,
            resource_id=resource_id,
        )
