"""SQLAlchemy models for Phase 5 SOC incidents, investigations, cases, SLAs, and notifications."""

import uuid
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

from app.extensions import db


class SecurityIncident(db.Model):
    """Security incident tracked through the SOC response lifecycle."""

    __tablename__ = "security_incidents"

    id = Column(Integer, primary_key=True)
    incident_ref = Column(String(32), unique=True, nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False, default="")
    category = Column(String(64), nullable=False, default="security_incident", index=True)
    classification = Column(String(64), nullable=False, default="suspicious_activity")
    severity = Column(String(16), nullable=False, default="medium", index=True)
    priority = Column(String(8), nullable=False, default="p3", index=True)
    risk_level = Column(String(16), nullable=False, default="medium")
    status = Column(String(32), nullable=False, default="new", index=True)
    source_id = Column(
        Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    assigned_to = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    root_cause = Column(Text, nullable=True)
    resolution_summary = Column(Text, nullable=True)
    evidence_summary = Column(JSON, nullable=False, default=dict)
    associated_assets = Column(JSON, nullable=False, default=list)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    closed_at = Column(DateTime(timezone=True), nullable=True)


class IncidentAlert(db.Model):
    """Associates security alerts with incidents while preventing duplicates."""

    __tablename__ = "incident_alerts"
    __table_args__ = (UniqueConstraint("incident_id", "alert_id", name="uq_incident_alert"),)

    id = Column(Integer, primary_key=True)
    incident_id = Column(
        Integer,
        ForeignKey("security_incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    alert_id = Column(
        Integer, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    linked_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class IncidentAssignmentHistory(db.Model):
    """Preserves historical ownership changes for incidents."""

    __tablename__ = "incident_assignment_histories"

    id = Column(Integer, primary_key=True)
    incident_id = Column(
        Integer,
        ForeignKey("security_incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    previous_assignee_id = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    new_assignee_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_by_email = Column(String(255), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class IncidentActivity(db.Model):
    """Timeline of incident actions, status transitions, and analyst notes."""

    __tablename__ = "incident_activities"

    id = Column(Integer, primary_key=True)
    incident_id = Column(
        Integer,
        ForeignKey("security_incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    actor_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_email = Column(String(255), nullable=True)
    activity_type = Column(String(64), nullable=False)
    from_status = Column(String(32), nullable=True)
    to_status = Column(String(32), nullable=True)
    details_json = Column(JSON, nullable=False, default=dict)
    is_internal = Column(Boolean, nullable=False, default=False)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )


class Investigation(db.Model):
    """Structured investigation workspace linked to a security incident."""

    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True)
    investigation_ref = Column(String(32), unique=True, nullable=False, index=True)
    incident_id = Column(
        Integer,
        ForeignKey("security_incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title = Column(String(255), nullable=False)
    objective = Column(Text, nullable=False, default="")
    hypothesis = Column(Text, nullable=False, default="")
    status = Column(String(32), nullable=False, default="open", index=True)
    assigned_to = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    conclusion = Column(Text, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class InvestigationFinding(db.Model):
    """Finding distinguishing observed evidence from analyst hypotheses."""

    __tablename__ = "investigation_findings"

    id = Column(Integer, primary_key=True)
    investigation_id = Column(
        Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_type = Column(String(32), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    supporting_event_ids = Column(JSON, nullable=False, default=list)
    confidence = Column(Integer, nullable=False, default=50)
    author_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    author_email = Column(String(255), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class InvestigationEvidence(db.Model):
    """Evidence item (event, alert, source, asset) linked to an investigation."""

    __tablename__ = "investigation_evidences"

    id = Column(Integer, primary_key=True)
    investigation_id = Column(
        Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_type = Column(String(32), nullable=False)
    reference_id = Column(String(128), nullable=False)
    summary = Column(Text, nullable=False, default="")
    metadata_json = Column(JSON, nullable=False, default=dict)
    added_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    added_by_email = Column(String(255), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class InvestigationNote(db.Model):
    """Analyst investigation note (internal by default)."""

    __tablename__ = "investigation_notes"

    id = Column(Integer, primary_key=True)
    investigation_id = Column(
        Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    author_email = Column(String(255), nullable=True)
    content = Column(Text, nullable=False)
    is_internal = Column(Boolean, nullable=False, default=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class SecurityCase(db.Model):
    """SOC case grouping one or more incidents with collaborators and SLA tracking."""

    __tablename__ = "security_cases"

    id = Column(Integer, primary_key=True)
    case_ref = Column(String(32), unique=True, nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False, default="")
    category = Column(String(64), nullable=False, default="investigation", index=True)
    severity = Column(String(16), nullable=False, default="medium", index=True)
    priority = Column(String(8), nullable=False, default="p3", index=True)
    status = Column(String(32), nullable=False, default="open", index=True)
    owner_id = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    collaborator_ids = Column(JSON, nullable=False, default=list)
    due_at = Column(DateTime(timezone=True), nullable=True)
    closure_reason = Column(Text, nullable=True)
    final_summary = Column(Text, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    closed_at = Column(DateTime(timezone=True), nullable=True)


class CaseIncident(db.Model):
    """Links incidents to a security case."""

    __tablename__ = "case_incidents"
    __table_args__ = (UniqueConstraint("case_id", "incident_id", name="uq_case_incident"),)

    id = Column(Integer, primary_key=True)
    case_id = Column(
        Integer, ForeignKey("security_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    incident_id = Column(
        Integer,
        ForeignKey("security_incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    linked_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class CaseAssignmentHistory(db.Model):
    """Preserves case ownership assignment history."""

    __tablename__ = "case_assignment_histories"

    id = Column(Integer, primary_key=True)
    case_id = Column(
        Integer, ForeignKey("security_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    previous_owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    new_owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_by_email = Column(String(255), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class CaseComment(db.Model):
    """Internal or shared comment on a security case."""

    __tablename__ = "case_comments"

    id = Column(Integer, primary_key=True)
    case_id = Column(
        Integer, ForeignKey("security_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    author_email = Column(String(255), nullable=True)
    content = Column(Text, nullable=False)
    is_internal = Column(Boolean, nullable=False, default=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class CaseActivity(db.Model):
    """Immutable case activity timeline."""

    __tablename__ = "case_activities"

    id = Column(Integer, primary_key=True)
    case_id = Column(
        Integer, ForeignKey("security_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    actor_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_email = Column(String(255), nullable=True)
    activity_type = Column(String(64), nullable=False)
    from_status = Column(String(32), nullable=True)
    to_status = Column(String(32), nullable=True)
    details_json = Column(JSON, nullable=False, default=dict)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )


class Notification(db.Model):
    """In-app notification with duplicate prevention."""

    __tablename__ = "notifications"
    __table_args__ = (UniqueConstraint("user_id", "dedup_key", name="uq_notification_user_dedup"),)

    id = Column(Integer, primary_key=True)
    notification_uuid = Column(
        String(36), unique=True, nullable=False, index=True, default=lambda: str(uuid.uuid4())
    )
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type = Column(String(64), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    resource_type = Column(String(64), nullable=True)
    resource_id = Column(Integer, nullable=True)
    dedup_key = Column(String(128), nullable=False)
    is_read = Column(Boolean, nullable=False, default=False, index=True)
    read_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )


class NotificationPreference(db.Model):
    """Per-user notification channel and event-type preferences."""

    __tablename__ = "notification_preferences"

    id = Column(Integer, primary_key=True)
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True
    )
    in_app_enabled = Column(Boolean, nullable=False, default=True)
    notify_on_critical = Column(Boolean, nullable=False, default=True)
    notify_on_assignment = Column(Boolean, nullable=False, default=True)
    notify_on_status_change = Column(Boolean, nullable=False, default=True)
    notify_on_comments = Column(Boolean, nullable=False, default=True)
    notify_on_sla_breach = Column(Boolean, nullable=False, default=True)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class SlaPolicy(db.Model):
    """Priority-based elapsed-time SLA configuration."""

    __tablename__ = "sla_policies"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), unique=True, nullable=False)
    priority = Column(String(8), unique=True, nullable=False, index=True)
    response_minutes = Column(Integer, nullable=False)
    resolution_minutes = Column(Integer, nullable=False)
    is_elapsed_time_only = Column(Boolean, nullable=False, default=True)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class SlaTracking(db.Model):
    """Tracks response/resolution deadlines and breach state for incidents and cases."""

    __tablename__ = "sla_trackings"
    __table_args__ = (UniqueConstraint("resource_type", "resource_id", name="uq_sla_resource"),)

    id = Column(Integer, primary_key=True)
    policy_id = Column(
        Integer, ForeignKey("sla_policies.id", ondelete="CASCADE"), nullable=False, index=True
    )
    resource_type = Column(String(32), nullable=False, index=True)
    resource_id = Column(Integer, nullable=False, index=True)
    priority = Column(String(8), nullable=False)
    response_due_at = Column(DateTime(timezone=True), nullable=False)
    resolution_due_at = Column(DateTime(timezone=True), nullable=False)
    first_responded_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    is_response_breached = Column(Boolean, nullable=False, default=False, index=True)
    is_resolution_breached = Column(Boolean, nullable=False, default=False, index=True)
    breached_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
