"""SQLAlchemy models for defensive incident response playbooks and execution checklists."""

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
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ResponsePlaybook(db.Model):
    """Reusable defensive incident response playbook template."""

    __tablename__ = "response_playbooks"

    id = Column(Integer, primary_key=True)
    code = Column(String(48), unique=True, nullable=False, index=True)
    title = Column(String(200), nullable=False)
    category = Column(String(64), nullable=False, default="general", index=True)
    severity_scope = Column(String(32), nullable=False, default="all")
    description = Column(Text, nullable=False, default="")
    steps_json = Column(JSON, nullable=False, default=list)
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)


class IncidentPlaybookRun(db.Model):
    """Tracked analyst checklist execution of a defensive playbook on an incident."""

    __tablename__ = "incident_playbook_runs"
    __table_args__ = (
        UniqueConstraint("incident_id", "playbook_id", name="uq_incident_playbook_run"),
    )

    id = Column(Integer, primary_key=True)
    incident_id = Column(
        Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    playbook_id = Column(
        Integer, ForeignKey("response_playbooks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    assigned_to_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status = Column(String(24), nullable=False, default="in_progress", index=True)
    step_states = Column(JSON, nullable=False, default=list)
    started_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    playbook = relationship("ResponsePlaybook")
