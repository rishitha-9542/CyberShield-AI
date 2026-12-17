"""SQLAlchemy models for the Evidence-Grounded AI Security Assistant."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    LargeBinary,
    String,
    Text,
)

from app.extensions import db


class AIProviderConfig(db.Model):
    """Configurable AI provider metadata with encrypted optional API key."""

    __tablename__ = "ai_provider_configs"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), unique=True, nullable=False, index=True)
    provider_type = Column(String(32), nullable=False, default="local_grounded")
    model_name = Column(String(120), nullable=False, default="cybershield-grounded-v1")
    endpoint_url = Column(String(512), nullable=True)
    api_key_enc = Column(LargeBinary(512), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class AISession(db.Model):
    """User-owned AI Security Assistant conversation session."""

    __tablename__ = "ai_sessions"

    id = Column(Integer, primary_key=True)
    session_uuid = Column(
        String(36), unique=True, nullable=False, index=True, default=lambda: str(uuid.uuid4())
    )
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title = Column(String(255), nullable=False, default="SOC Assistant Session")
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class AIMessage(db.Model):
    """Individual prompt or evidence-grounded response in an AISession."""

    __tablename__ = "ai_messages"

    id = Column(Integer, primary_key=True)
    session_id = Column(
        Integer, ForeignKey("ai_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role = Column(String(16), nullable=False)
    content = Column(Text, nullable=False)
    provider_name = Column(String(120), nullable=True)
    confirmed_facts = Column(JSON, nullable=False, default=list)
    hypotheses = Column(JSON, nullable=False, default=list)
    recommendations = Column(JSON, nullable=False, default=list)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )


class AIResponseEvidence(db.Model):
    """Traceable reference linking an AI response to authorized platform records."""

    __tablename__ = "ai_response_evidences"

    id = Column(Integer, primary_key=True)
    message_id = Column(
        Integer, ForeignKey("ai_messages.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_type = Column(String(32), nullable=False)
    reference_id = Column(Integer, nullable=False)
    summary = Column(Text, nullable=False)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
