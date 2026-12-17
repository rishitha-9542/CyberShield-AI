"""Asynchronous Celery tasks for threat detection and event correlation."""

from flask import current_app

from app.extensions import celery_app
from app.services.detection_engine import evaluate_events_for_batch


@celery_app.task(
    bind=True,
    name="cybershield.evaluate_batch_detections",
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=3,
    acks_late=True,
)
def evaluate_batch_detections_task(self, batch_id: int) -> dict:
    """Evaluate detection rules against a completed ingestion batch."""
    return evaluate_events_for_batch(batch_id)


def dispatch_detection_for_batch(batch_id: int) -> None:
    """Run detection eagerly in tests/eager mode or enqueue to Celery."""
    if current_app.config.get("CELERY_TASK_ALWAYS_EAGER"):
        evaluate_events_for_batch(batch_id)
    else:  # pragma: no cover - requires live Celery broker
        evaluate_batch_detections_task.delay(batch_id)
