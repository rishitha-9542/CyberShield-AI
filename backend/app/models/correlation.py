"""SQLAlchemy models for Cross-Source Event Correlation and Threat Enrichment."""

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


class CorrelationRule(db.Model):
    """Configurable cross-source correlation rule."""

    __tablename__ = "correlation_rules"

    id = Column(Integer, primary_key=True)
    name = Column(String(150), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=False, default="")
    group_by_field = Column(String(64), nullable=False, default="source_ip")
    window_minutes = Column(Integer, nullable=False, default=30)
    min_distinct_sources = Column(Integer, nullable=False, default=2)
    min_events = Column(Integer, nullable=False, default=2)
    severity = Column(String(16), nullable=False, default="high")
    is_enabled = Column(Boolean, nullable=False, default=True, index=True)
    is_system = Column(Boolean, nullable=False, default=False)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class CorrelationGroup(db.Model):
    """Deduplicated cross-source correlation group enriched with TI and ML signals."""

    __tablename__ = "correlation_groups"
    __table_args__ = (UniqueConstraint("rule_id", "dedup_key", name="uq_corr_rule_dedup"),)

    id = Column(Integer, primary_key=True)
    group_uuid = Column(
        String(36), unique=True, nullable=False, index=True, default=lambda: str(uuid.uuid4())
    )
    rule_id = Column(
        Integer, ForeignKey("correlation_rules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    dedup_key = Column(String(64), nullable=False, index=True)
    entity_field = Column(String(64), nullable=False)
    entity_value = Column(String(255), nullable=False, index=True)
    source_ids = Column(JSON, nullable=False, default=list)
    event_count = Column(Integer, nullable=False, default=0)
    ioc_match_count = Column(Integer, nullable=False, default=0)
    max_anomaly_score = Column(Float, nullable=True)
    enriched_risk_score = Column(Float, nullable=False, default=0.0, index=True)
    explanation = Column(Text, nullable=False)
    first_seen_at = Column(DateTime(timezone=True), nullable=False)
    last_seen_at = Column(DateTime(timezone=True), nullable=False, index=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class CorrelationEvidence(db.Model):
    """Individual observed event, IOC match, or ML signal linked to a CorrelationGroup."""

    __tablename__ = "correlation_evidences"
    __table_args__ = (
        UniqueConstraint("group_id", "evidence_kind", "reference_id", name="uq_corr_evidence"),
    )

    id = Column(Integer, primary_key=True)
    group_id = Column(
        Integer, ForeignKey("correlation_groups.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_kind = Column(String(32), nullable=False)
    reference_id = Column(Integer, nullable=False)
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    summary = Column(Text, nullable=False)
    is_observed = Column(Boolean, nullable=False, default=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
