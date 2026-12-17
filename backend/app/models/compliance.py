"""SQLAlchemy models for compliance frameworks, controls, assessments, evidence, and gaps."""

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ComplianceFramework(db.Model):
    """Configurable security compliance framework catalog."""

    __tablename__ = "compliance_frameworks"

    id = Column(Integer, primary_key=True)
    code = Column(String(48), unique=True, nullable=False, index=True)
    name = Column(String(160), nullable=False)
    version = Column(String(32), nullable=False, default="1.0")
    description = Column(Text, nullable=False, default="")
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)

    controls = relationship(
        "ComplianceControl",
        back_populates="framework",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class ComplianceControl(db.Model):
    """Individual control mapped to a compliance framework."""

    __tablename__ = "compliance_controls"
    __table_args__ = (
        UniqueConstraint("framework_id", "control_code", name="uq_framework_control_code"),
    )

    id = Column(Integer, primary_key=True)
    framework_id = Column(
        Integer,
        ForeignKey("compliance_frameworks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    control_code = Column(String(48), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    domain = Column(String(120), nullable=False, default="General")
    description = Column(Text, nullable=False, default="")
    verification_mode = Column(String(32), nullable=False, default="manual_configured")
    status = Column(String(32), nullable=False, default="not_assessed", index=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    framework = relationship("ComplianceFramework", back_populates="controls")
    assessments = relationship(
        "ComplianceAssessment",
        back_populates="control",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    gaps = relationship(
        "ComplianceGap",
        back_populates="control",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class ComplianceAssessment(db.Model):
    """Point-in-time assessment record for a compliance control."""

    __tablename__ = "compliance_assessments"

    id = Column(Integer, primary_key=True)
    framework_id = Column(
        Integer,
        ForeignKey("compliance_frameworks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    control_id = Column(
        Integer,
        ForeignKey("compliance_controls.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    assessor_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status = Column(String(32), nullable=False, index=True)
    verification_type = Column(String(32), nullable=False, default="configured_attestation")
    notes = Column(Text, nullable=False, default="")
    assessed_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)

    control = relationship("ComplianceControl", back_populates="assessments")
    evidence_items = relationship(
        "ComplianceEvidence",
        back_populates="assessment",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class ComplianceEvidence(db.Model):
    """Traceable compliance evidence with provenance metadata."""

    __tablename__ = "compliance_evidence"

    id = Column(Integer, primary_key=True)
    assessment_id = Column(
        Integer,
        ForeignKey("compliance_assessments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    control_id = Column(
        Integer,
        ForeignKey("compliance_controls.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_type = Column(String(32), nullable=False, default="document_ref")
    title = Column(String(255), nullable=False)
    provenance_source = Column(String(160), nullable=False)
    reference_uri = Column(String(512), nullable=False, default="")
    checksum_sha256 = Column(String(64), nullable=True)
    uploaded_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    collected_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)

    assessment = relationship("ComplianceAssessment", back_populates="evidence_items")


class ComplianceGap(db.Model):
    """Identified compliance gap optionally linked to a remediation task."""

    __tablename__ = "compliance_gaps"

    id = Column(Integer, primary_key=True)
    framework_id = Column(
        Integer,
        ForeignKey("compliance_frameworks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    control_id = Column(
        Integer,
        ForeignKey("compliance_controls.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False, default="")
    severity = Column(String(24), nullable=False, default="medium", index=True)
    status = Column(String(32), nullable=False, default="open", index=True)
    remediation_task_id = Column(
        Integer, ForeignKey("remediation_tasks.id", ondelete="SET NULL"), nullable=True
    )
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    due_date = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    control = relationship("ComplianceControl", back_populates="gaps")
