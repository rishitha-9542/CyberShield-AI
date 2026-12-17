"""SQLAlchemy models for enterprise security reports, schedules, and executions."""

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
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


class EnterpriseReport(db.Model):
    """Generated enterprise security report backed by live database queries."""

    __tablename__ = "enterprise_reports"

    id = Column(Integer, primary_key=True)
    title = Column(String(255), nullable=False)
    report_type = Column(String(48), nullable=False, index=True)
    date_from = Column(DateTime(timezone=True), nullable=True)
    date_to = Column(DateTime(timezone=True), nullable=True)
    asset_filter = Column(String(160), nullable=True)
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    generated_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    generated_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    summary_json = Column(JSON, nullable=False, default=dict)
    status = Column(String(24), nullable=False, default="completed", index=True)


class ReportSchedule(db.Model):
    """Recurring enterprise report schedule executed via Celery."""

    __tablename__ = "report_schedules"

    id = Column(Integer, primary_key=True)
    name = Column(String(160), nullable=False)
    report_type = Column(String(48), nullable=False, index=True)
    cron_expression = Column(String(64), nullable=False, default="0 6 * * 1")
    export_format = Column(String(16), nullable=False, default="pdf")
    asset_filter = Column(String(160), nullable=True)
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    last_run_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)

    executions = relationship(
        "ReportExecution",
        back_populates="schedule",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class ReportExecution(db.Model):
    """Execution audit record for a scheduled enterprise report."""

    __tablename__ = "report_executions"

    id = Column(Integer, primary_key=True)
    schedule_id = Column(
        Integer, ForeignKey("report_schedules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    report_id = Column(
        Integer, ForeignKey("enterprise_reports.id", ondelete="SET NULL"), nullable=True
    )
    status = Column(String(24), nullable=False, default="queued", index=True)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    schedule = relationship("ReportSchedule", back_populates="executions")
