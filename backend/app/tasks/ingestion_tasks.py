"""Asynchronous Celery tasks for log ingestion and normalization."""

from flask import current_app

from app.extensions import celery_app
from app.services.ingestion_service import process_ingestion_batch
from app.tasks.detection_tasks import dispatch_detection_for_batch


@celery_app.task(
    bind=True,
    name="cybershield.process_ingestion_batch",
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=3,
    acks_late=True,
)
def process_ingestion_batch_task(self, batch_id: int) -> dict:
    """Process an ingestion batch asynchronously with retry safety."""
    batch = process_ingestion_batch(batch_id)
    if batch.parsed_records > 0:
        dispatch_detection_for_batch(batch.id)
    return {
        "batch_id": batch.id,
        "status": batch.status,
        "parsed_records": batch.parsed_records,
        "duplicate_records": batch.duplicate_records,
        "failed_records": batch.failed_records,
    }


def dispatch_ingestion_batch(batch_id: int) -> None:
    """Run batch eagerly in tests/eager mode or enqueue to Celery."""
    if current_app.config.get("CELERY_TASK_ALWAYS_EAGER"):
        batch = process_ingestion_batch(batch_id)
        if batch.parsed_records > 0:
            dispatch_detection_for_batch(batch.id)
    else:  # pragma: no cover - requires live Celery broker
        process_ingestion_batch_task.delay(batch_id)
