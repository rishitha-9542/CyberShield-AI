"""SQLAlchemy models for enterprise integrations, executions, and signed webhooks."""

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


class IntegrationConfig(db.Model):
    """Enterprise external integration with encrypted credentials and SSRF-safe URL."""

    __tablename__ = "integration_configs"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), unique=True, nullable=False, index=True)
    integration_type = Column(String(48), nullable=False, index=True)
    endpoint_url = Column(String(512), nullable=False)
    encrypted_credentials = Column(Text, nullable=True)
    config_json = Column(JSON, nullable=False, default=dict)
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    health_status = Column(String(24), nullable=False, default="unknown", index=True)
    retry_count = Column(Integer, nullable=False, default=0)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    executions = relationship(
        "IntegrationExecution",
        back_populates="integration",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class IntegrationExecution(db.Model):
    """Execution and retry history for an enterprise integration."""

    __tablename__ = "integration_executions"

    id = Column(Integer, primary_key=True)
    integration_id = Column(
        Integer,
        ForeignKey("integration_configs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    status = Column(String(24), nullable=False, default="queued", index=True)
    attempt_number = Column(Integer, nullable=False, default=1)
    response_code = Column(Integer, nullable=True)
    error_message = Column(Text, nullable=True)
    executed_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)

    integration = relationship("IntegrationConfig", back_populates="executions")


class WebhookSubscription(db.Model):
    """Signed webhook subscription with HMAC verification and replay protection."""

    __tablename__ = "webhook_subscriptions"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    target_url = Column(String(512), nullable=False)
    event_types = Column(JSON, nullable=False, default=list)
    encrypted_signing_secret = Column(Text, nullable=False)
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)


class WebhookDeliveryNonce(db.Model):
    """Tracks processed webhook delivery IDs to prevent duplicate/replay processing."""

    __tablename__ = "webhook_delivery_nonces"
    __table_args__ = (
        UniqueConstraint("subscription_id", "delivery_id", name="uq_webhook_delivery_nonce"),
    )

    id = Column(Integer, primary_key=True)
    subscription_id = Column(
        Integer, ForeignKey("webhook_subscriptions.id", ondelete="CASCADE"), nullable=False
    )
    delivery_id = Column(String(128), nullable=False)
    received_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
