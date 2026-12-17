"""SQLAlchemy models for Threat Intelligence feeds, IOCs, and event matches."""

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
    UniqueConstraint,
)

from app.extensions import db


class ThreatIntelFeed(db.Model):
    """Configured external or internal Threat Intelligence feed."""

    __tablename__ = "threat_intel_feeds"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), unique=True, nullable=False, index=True)
    feed_format = Column(String(32), nullable=False, default="stix2")
    feed_url = Column(String(512), nullable=True)
    description = Column(Text, nullable=False, default="")
    api_key_enc = Column(LargeBinary(512), nullable=True)
    is_enabled = Column(Boolean, nullable=False, default=True, index=True)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    last_sync_status = Column(String(32), nullable=False, default="pending")
    last_sync_error = Column(Text, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class ThreatIndicator(db.Model):
    """Validated, normalized Indicator of Compromise (IOC)."""

    __tablename__ = "threat_indicators"
    __table_args__ = (UniqueConstraint("ioc_type", "value_hash", name="uq_ioc_type_hash"),)

    id = Column(Integer, primary_key=True)
    indicator_uuid = Column(
        String(36), unique=True, nullable=False, index=True, default=lambda: str(uuid.uuid4())
    )
    feed_id = Column(
        Integer, ForeignKey("threat_intel_feeds.id", ondelete="SET NULL"), nullable=True, index=True
    )
    ioc_type = Column(String(16), nullable=False, index=True)
    value = Column(String(512), nullable=False)
    value_hash = Column(String(64), nullable=False, index=True)
    confidence = Column(Integer, nullable=False, default=75)
    severity = Column(String(16), nullable=False, default="medium")
    source_name = Column(String(120), nullable=False, default="manual")
    tags = Column(JSON, nullable=False, default=list)
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    first_seen_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    last_seen_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    expires_at = Column(DateTime(timezone=True), nullable=True, index=True)


class ThreatIndicatorMatch(db.Model):
    """Traceable match between an active IOC and a normalized SecurityEvent."""

    __tablename__ = "threat_indicator_matches"
    __table_args__ = (UniqueConstraint("indicator_id", "event_id", name="uq_ioc_event_match"),)

    id = Column(Integer, primary_key=True)
    indicator_id = Column(
        Integer, ForeignKey("threat_indicators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_id = Column(
        Integer, ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    matched_field = Column(String(64), nullable=False)
    matched_value = Column(String(512), nullable=False)
    matched_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )
