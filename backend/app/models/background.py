"""SQLAlchemy model for background Celery task runs, retries, and dead-letter tracking."""

from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Integer, JSON, String, Text

from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class BackgroundTaskRun(db.Model):
    """Tracks asynchronous Celery task execution, idempotency, retries, and dead-letters."""

    __tablename__ = "background_task_runs"

    id = Column(Integer, primary_key=True)
    task_name = Column(String(120), nullable=False, index=True)
    celery_task_id = Column(String(120), nullable=True, index=True)
    idempotency_key = Column(String(160), unique=True, nullable=True, index=True)
    status = Column(String(24), nullable=False, default="queued", index=True)
    attempts = Column(Integer, nullable=False, default=0)
    max_retries = Column(Integer, nullable=False, default=3)
    next_retry_at = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(Text, nullable=True)
    payload_summary = Column(JSON, nullable=False, default=dict)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
