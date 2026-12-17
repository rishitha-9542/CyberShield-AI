"""Immutable security audit log model."""

from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String

from app.extensions import db


class AuditLog(db.Model):
    """Security-relevant event audit trail."""

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True)
    actor_id = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_email = Column(String(255), nullable=True)
    actor_ip = Column(String(45), nullable=True)
    user_agent = Column(String(255), nullable=True)
    event_type = Column(String(100), nullable=False, index=True)
    outcome = Column(String(32), nullable=False, default="success")
    resource_type = Column(String(64), nullable=True)
    resource_id = Column(String(64), nullable=True)
    details_json = Column(JSON, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )
