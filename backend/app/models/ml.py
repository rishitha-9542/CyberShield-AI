"""SQLAlchemy models for Scikit-learn ML models, versions, training runs, and anomalies."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)

from app.extensions import db


class MLModel(db.Model):
    """Logical ML model definition (e.g., IsolationForest anomaly detector)."""

    __tablename__ = "ml_models"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), unique=True, nullable=False, index=True)
    algorithm = Column(String(64), nullable=False, default="IsolationForest")
    description = Column(Text, nullable=False, default="")
    anomaly_threshold = Column(Float, nullable=False, default=-0.05)
    active_version_id = Column(Integer, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class MLModelVersion(db.Model):
    """Versioned trained Scikit-learn pipeline artifact and evaluation metrics."""

    __tablename__ = "ml_model_versions"
    __table_args__ = (UniqueConstraint("model_id", "version", name="uq_ml_model_version"),)

    id = Column(Integer, primary_key=True)
    model_id = Column(
        Integer, ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version = Column(String(32), nullable=False)
    artifact_path = Column(String(512), nullable=False)
    feature_names = Column(JSON, nullable=False, default=list)
    feature_stats = Column(JSON, nullable=False, default=dict)
    metrics_json = Column(JSON, nullable=False, default=dict)
    is_active = Column(Boolean, nullable=False, default=False, index=True)
    trained_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class ModelTrainingRun(db.Model):
    """Tracks asynchronous or synchronous ML training executions."""

    __tablename__ = "model_training_runs"

    id = Column(Integer, primary_key=True)
    run_uuid = Column(
        String(36), unique=True, nullable=False, index=True, default=lambda: str(uuid.uuid4())
    )
    model_id = Column(
        Integer, ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version_id = Column(
        Integer, ForeignKey("ml_model_versions.id", ondelete="SET NULL"), nullable=True
    )
    status = Column(String(32), nullable=False, default="pending", index=True)
    sample_count = Column(Integer, nullable=False, default=0)
    contamination = Column(Float, nullable=False, default=0.05)
    triggered_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    error_message = Column(Text, nullable=True)
    started_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    completed_at = Column(DateTime(timezone=True), nullable=True)


class AnomalyDetectionResult(db.Model):
    """Stores ML anomaly inference score and explainable feature contributions."""

    __tablename__ = "anomaly_detection_results"
    __table_args__ = (
        UniqueConstraint("model_version_id", "event_id", name="uq_anomaly_version_event"),
    )

    id = Column(Integer, primary_key=True)
    result_uuid = Column(
        String(36), unique=True, nullable=False, index=True, default=lambda: str(uuid.uuid4())
    )
    model_id = Column(
        Integer, ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_version_id = Column(
        Integer, ForeignKey("ml_model_versions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_id = Column(
        Integer, ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    anomaly_score = Column(Float, nullable=False, index=True)
    is_anomaly = Column(Boolean, nullable=False, default=False, index=True)
    contributing_features = Column(JSON, nullable=False, default=list)
    explanation = Column(Text, nullable=False)
    evaluated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )
