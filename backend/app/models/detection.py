"""SQLAlchemy models for Phase 4 detection rules, results, alerts, and risk scoring."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.extensions import db


class DetectionRule(db.Model):
    """Validated defensive detection, threshold, or correlation rule."""

    __tablename__ = "detection_rules"

    id = Column(Integer, primary_key=True)
    name = Column(String(150), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=False, default="")
    category = Column(String(64), nullable=False, index=True)
    severity = Column(String(16), nullable=False, default="medium", index=True)
    rule_type = Column(String(32), nullable=False, default="match", index=True)
    is_enabled = Column(Boolean, nullable=False, default=True, index=True)
    is_system = Column(Boolean, nullable=False, default=False)
    mitre_tactic = Column(String(64), nullable=True)
    mitre_technique = Column(String(32), nullable=True)
    confidence = Column(Integer, nullable=False, default=75)
    condition_json = Column(JSON, nullable=False, default=dict)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class DetectionResult(db.Model):
    """Idempotent record of a rule evaluation match against normalized events."""

    __tablename__ = "detection_results"
    __table_args__ = (UniqueConstraint("rule_id", "dedup_hash", name="uq_detection_rule_dedup"),)

    id = Column(Integer, primary_key=True)
    result_uuid = Column(
        String(36), unique=True, nullable=False, index=True, default=lambda: str(uuid.uuid4())
    )
    rule_id = Column(
        Integer, ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_id = Column(
        Integer, ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    batch_id = Column(
        Integer, ForeignKey("ingestion_batches.id", ondelete="SET NULL"), nullable=True, index=True
    )
    dedup_hash = Column(String(64), nullable=False, index=True)
    status = Column(String(32), nullable=False, default="matched")
    evidence_json = Column(JSON, nullable=False, default=dict)
    evaluated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )

    rule = relationship("DetectionRule")


class Alert(db.Model):
    """Security alert generated from detection results with deduplication."""

    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_source_status", "source_id", "status"),)

    id = Column(Integer, primary_key=True)
    alert_uuid = Column(
        String(36), unique=True, nullable=False, index=True, default=lambda: str(uuid.uuid4())
    )
    fingerprint = Column(String(64), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False, default="")
    severity = Column(String(16), nullable=False, default="medium", index=True)
    status = Column(String(32), nullable=False, default="new", index=True)
    confidence = Column(Integer, nullable=False, default=75)
    category = Column(String(64), nullable=False, index=True)
    rule_id = Column(
        Integer, ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    primary_event_id = Column(
        Integer, ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True
    )
    assigned_to = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    hit_count = Column(Integer, nullable=False, default=1)
    related_event_ids = Column(JSON, nullable=False, default=list)
    evidence_json = Column(JSON, nullable=False, default=dict)
    resolution_notes = Column(Text, nullable=True)
    first_seen_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    last_seen_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    risk_assessment = relationship(
        "RiskAssessment",
        uselist=False,
        back_populates="alert",
        cascade="all, delete-orphan",
    )


class AlertHistory(db.Model):
    """Immutable timeline of alert status, assignment, and deduplication events."""

    __tablename__ = "alert_histories"

    id = Column(Integer, primary_key=True)
    alert_id = Column(
        Integer, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    actor_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_email = Column(String(255), nullable=True)
    action = Column(String(64), nullable=False)
    from_status = Column(String(32), nullable=True)
    to_status = Column(String(32), nullable=True)
    details_json = Column(JSON, nullable=False, default=dict)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )


class AlertNote(db.Model):
    """Analyst investigation note attached to an alert."""

    __tablename__ = "alert_notes"

    id = Column(Integer, primary_key=True)
    alert_id = Column(
        Integer, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    author_email = Column(String(255), nullable=True)
    content = Column(Text, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )


class RiskAssessment(db.Model):
    """Transparent, explainable risk score computed for an alert."""

    __tablename__ = "risk_assessments"

    id = Column(Integer, primary_key=True)
    alert_id = Column(
        Integer,
        ForeignKey("alerts.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    score = Column(Float, nullable=False, index=True)
    risk_level = Column(String(16), nullable=False, index=True)
    event_severity_weight = Column(Float, nullable=False)
    confidence_weight = Column(Float, nullable=False)
    asset_importance_weight = Column(Float, nullable=False)
    evidence_factor = Column(Float, nullable=False)
    inputs_json = Column(JSON, nullable=False, default=dict)
    explanation = Column(Text, nullable=False)
    assessed_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    alert = relationship("Alert", back_populates="risk_assessment")
