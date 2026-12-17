"""SQLAlchemy models for log sources, ingestion batches, events, and parsing errors."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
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


class LogSource(db.Model):
    """Authorized telemetry source configuration and health metadata."""

    __tablename__ = "log_sources"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), unique=True, nullable=False, index=True)
    source_type = Column(String(32), nullable=False, index=True)
    parser_type = Column(String(32), nullable=False, default="json")
    description = Column(String(255), nullable=False, default="")
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    connection_status = Column(String(32), nullable=False, default="pending")
    config_json = Column(JSON, nullable=False, default=dict)
    allowed_roles = Column(JSON, nullable=False, default=list)
    ingest_key_prefix = Column(String(16), nullable=True, index=True)
    ingest_key_hash = Column(String(64), unique=True, nullable=True, index=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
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


class IngestionBatch(db.Model):
    """Tracks an asynchronous or synchronous log ingestion batch."""

    __tablename__ = "ingestion_batches"
    __table_args__ = (
        UniqueConstraint("source_id", "idempotency_key", name="uq_batch_source_idempotency"),
    )

    id = Column(Integer, primary_key=True)
    batch_uuid = Column(
        String(36), unique=True, nullable=False, index=True, default=lambda: str(uuid.uuid4())
    )
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    submitted_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    ingest_mode = Column(String(32), nullable=False)
    idempotency_key = Column(String(128), nullable=True)
    status = Column(String(32), nullable=False, default="pending", index=True)
    total_records = Column(Integer, nullable=False, default=0)
    parsed_records = Column(Integer, nullable=False, default=0)
    duplicate_records = Column(Integer, nullable=False, default=0)
    failed_records = Column(Integer, nullable=False, default=0)
    original_filename = Column(String(255), nullable=True)
    raw_payload_json = Column(JSON, nullable=True)
    error_summary = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )
    completed_at = Column(DateTime(timezone=True), nullable=True)

    processing_status = relationship(
        "EventProcessingStatus",
        uselist=False,
        back_populates="batch",
        cascade="all, delete-orphan",
    )


class EventProcessingStatus(db.Model):
    """Tracks pipeline stage and retry attempts for an ingestion batch."""

    __tablename__ = "event_processing_statuses"

    id = Column(Integer, primary_key=True)
    batch_id = Column(
        Integer,
        ForeignKey("ingestion_batches.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    stage = Column(String(32), nullable=False, default="received")
    attempts = Column(Integer, nullable=False, default=0)
    last_error = Column(Text, nullable=True)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    batch = relationship("IngestionBatch", back_populates="processing_status")


class SecurityEvent(db.Model):
    """Normalized Common Security Event Schema record."""

    __tablename__ = "security_events"
    __table_args__ = (
        UniqueConstraint("source_id", "event_hash", name="uq_event_source_hash"),
        Index("ix_security_events_source_ts", "source_id", "event_timestamp"),
    )

    id = Column(Integer, primary_key=True)
    event_uuid = Column(
        String(36), unique=True, nullable=False, index=True, default=lambda: str(uuid.uuid4())
    )
    batch_id = Column(
        Integer, ForeignKey("ingestion_batches.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_hash = Column(String(64), nullable=False, index=True)
    event_timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    ingested_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    hostname = Column(String(255), nullable=True, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True, index=True)
    username = Column(String(128), nullable=True, index=True)
    event_category = Column(String(64), nullable=False, index=True)
    event_action = Column(String(64), nullable=False, index=True)
    severity = Column(String(16), nullable=False, default="info", index=True)
    protocol = Column(String(16), nullable=True)
    parser_name = Column(String(64), nullable=False)
    parser_version = Column(String(32), nullable=False)
    raw_event = Column(Text, nullable=False)
    parsed_attributes = Column(JSON, nullable=False, default=dict)


class ParsingError(db.Model):
    """Tracks malformed or unparseable log records without silent drops."""

    __tablename__ = "parsing_errors"

    id = Column(Integer, primary_key=True)
    batch_id = Column(
        Integer, ForeignKey("ingestion_batches.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    record_index = Column(Integer, nullable=False)
    parser_name = Column(String(64), nullable=False)
    error_code = Column(String(64), nullable=False)
    error_message = Column(Text, nullable=False)
    raw_record = Column(Text, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
