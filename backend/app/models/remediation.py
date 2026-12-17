"""SQLAlchemy models for remediation tasks, history, risk acceptances, and asset risk profiles."""

from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class RemediationTask(db.Model):
    """Tracked remediation workflow item requiring verification evidence before closure."""

    __tablename__ = "remediation_tasks"

    id = Column(Integer, primary_key=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False, default="")
    vulnerability_id = Column(
        Integer, ForeignKey("vulnerabilities.id", ondelete="SET NULL"), nullable=True, index=True
    )
    asset_identifier = Column(String(160), nullable=True, index=True)
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    priority = Column(String(24), nullable=False, default="medium", index=True)
    status = Column(String(32), nullable=False, default="open", index=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    approved_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    due_date = Column(DateTime(timezone=True), nullable=True, index=True)
    verification_evidence = Column(Text, nullable=True)
    verified_at = Column(DateTime(timezone=True), nullable=True)
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    history = relationship(
        "RemediationHistory",
        back_populates="task",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class RemediationHistory(db.Model):
    """Immutable audit trail of remediation task transitions and assignments."""

    __tablename__ = "remediation_history"

    id = Column(Integer, primary_key=True)
    task_id = Column(
        Integer, ForeignKey("remediation_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    actor_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(64), nullable=False)
    previous_status = Column(String(32), nullable=True)
    new_status = Column(String(32), nullable=True)
    notes = Column(Text, nullable=False, default="")
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)

    task = relationship("RemediationTask", back_populates="history")


class RiskAcceptance(db.Model):
    """Time-bound risk acceptance record with justification and approval."""

    __tablename__ = "risk_acceptances"

    id = Column(Integer, primary_key=True)
    asset_identifier = Column(String(160), nullable=True, index=True)
    vulnerability_id = Column(
        Integer, ForeignKey("vulnerabilities.id", ondelete="SET NULL"), nullable=True, index=True
    )
    remediation_task_id = Column(
        Integer, ForeignKey("remediation_tasks.id", ondelete="SET NULL"), nullable=True
    )
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    justification = Column(Text, nullable=False)
    compensating_controls = Column(Text, nullable=False, default="")
    status = Column(String(24), nullable=False, default="pending", index=True)
    requested_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    approved_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AssetRiskProfile(db.Model):
    """Aggregated asset risk profile and historical trend across Phase 1-7 signals."""

    __tablename__ = "asset_risk_profiles"

    id = Column(Integer, primary_key=True)
    asset_identifier = Column(String(160), unique=True, nullable=False, index=True)
    asset_type = Column(String(64), nullable=False, default="host")
    criticality = Column(String(24), nullable=False, default="medium")
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    risk_score = Column(Float, nullable=False, default=0.0, index=True)
    risk_level = Column(String(24), nullable=False, default="low")
    open_vulnerabilities_count = Column(Integer, nullable=False, default=0)
    open_alerts_count = Column(Integer, nullable=False, default=0)
    open_incidents_count = Column(Integer, nullable=False, default=0)
    ml_anomaly_count = Column(Integer, nullable=False, default=0)
    ti_match_count = Column(Integer, nullable=False, default=0)
    score_factors = Column(JSON, nullable=False, default=dict)
    risk_trend = Column(JSON, nullable=False, default=list)
    last_calculated_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)
