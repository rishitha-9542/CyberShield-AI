"""Asynchronous Celery tasks for ML model training and anomaly inference."""

from flask import current_app

from app.extensions import celery_app
from app.ml.anomaly_service import run_inference_on_events, train_anomaly_model


@celery_app.task(
    bind=True,
    name="cybershield.train_anomaly_model",
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=2,
    acks_late=True,
)
def train_anomaly_model_task(
    self,
    model_id: int,
    contamination: float = 0.05,
    source_id: int | None = None,
    triggered_by_id: int | None = None,
    actor_email: str | None = None,
) -> dict:
    """Train ML anomaly detection model asynchronously."""
    run = train_anomaly_model(
        model_id=model_id,
        contamination=contamination,
        source_id=source_id,
        triggered_by_id=triggered_by_id,
        actor_email=actor_email,
    )
    return {"run_id": run.id, "status": run.status, "sample_count": run.sample_count}


@celery_app.task(
    bind=True,
    name="cybershield.infer_anomaly_batch",
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=3,
    acks_late=True,
)
def infer_anomaly_batch_task(self, model_id: int, source_id: int | None = None) -> dict:
    """Run ML anomaly inference asynchronously."""
    return run_inference_on_events(model_id=model_id, source_id=source_id)


def dispatch_ml_training(
    model_id: int,
    contamination: float,
    source_id: int | None,
    triggered_by_id: int | None,
    actor_email: str | None,
) -> dict:
    """Run training eagerly in tests or enqueue via Celery."""
    if current_app.config.get("CELERY_TASK_ALWAYS_EAGER"):
        run = train_anomaly_model(
            model_id=model_id,
            contamination=contamination,
            source_id=source_id,
            triggered_by_id=triggered_by_id,
            actor_email=actor_email,
        )
        return {"run_id": run.id, "status": run.status, "version_id": run.version_id}
    train_anomaly_model_task.delay(
        model_id=model_id,
        contamination=contamination,
        source_id=source_id,
        triggered_by_id=triggered_by_id,
        actor_email=actor_email,
    )
    return {"status": "queued"}
