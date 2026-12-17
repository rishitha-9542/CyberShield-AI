"""Marshmallow schemas for Phase 5 SOC incidents, investigations, cases, SLAs, and notifications."""

from marshmallow import Schema, fields, validate

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_PRIORITIES = ("p1", "p2", "p3", "p4")
VALID_INCIDENT_STATUSES = (
    "new",
    "triage",
    "investigating",
    "containment",
    "eradication",
    "recovery",
    "resolved",
    "closed",
    "reopened",
)
VALID_INVESTIGATION_STATUSES = ("open", "active", "completed", "archived")
VALID_FINDING_TYPES = ("observed_evidence", "hypothesis", "assumption")
VALID_EVIDENCE_TYPES = ("security_event", "alert", "log_source", "asset", "external_ref")
VALID_CASE_STATUSES = ("open", "in_progress", "pending", "resolved", "closed")


class CreateIncidentSchema(Schema):
    """Schema for creating a security incident from alerts or manually."""

    title = fields.Str(required=True, validate=validate.Length(min=3, max=255))
    description = fields.Str(load_default="", validate=validate.Length(max=5000))
    category = fields.Str(load_default="security_incident", validate=validate.Length(min=2, max=64))
    classification = fields.Str(
        load_default="suspicious_activity", validate=validate.Length(min=2, max=64)
    )
    severity = fields.Str(load_default="medium", validate=validate.OneOf(VALID_SEVERITIES))
    priority = fields.Str(load_default="p3", validate=validate.OneOf(VALID_PRIORITIES))
    risk_level = fields.Str(load_default="medium", validate=validate.OneOf(VALID_SEVERITIES))
    source_id = fields.Int(load_default=None, allow_none=True)
    assigned_to = fields.Int(load_default=None, allow_none=True)
    alert_ids = fields.List(fields.Int(), load_default=list)
    associated_assets = fields.List(
        fields.Str(validate=validate.Length(max=128)), load_default=list
    )
    evidence_summary = fields.Dict(load_default=dict)


class UpdateIncidentSchema(Schema):
    """Schema for updating incident metadata and root-cause details."""

    title = fields.Str(load_default=None, allow_none=True, validate=validate.Length(min=3, max=255))
    description = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=5000))
    category = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=64))
    classification = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(max=64)
    )
    severity = fields.Str(
        load_default=None, allow_none=True, validate=validate.OneOf(VALID_SEVERITIES)
    )
    priority = fields.Str(
        load_default=None, allow_none=True, validate=validate.OneOf(VALID_PRIORITIES)
    )
    root_cause = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=5000))
    resolution_summary = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(max=5000)
    )


class UpdateIncidentStatusSchema(Schema):
    """Schema for transitioning incident status."""

    status = fields.Str(required=True, validate=validate.OneOf(VALID_INCIDENT_STATUSES))
    root_cause = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=5000))
    resolution_summary = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(max=5000)
    )


class AssignUserSchema(Schema):
    """Schema for assigning an incident or case to an active user."""

    assigned_to = fields.Int(required=True, allow_none=True)


class LinkAlertsSchema(Schema):
    """Schema for associating alerts with an incident."""

    alert_ids = fields.List(fields.Int(), required=True, validate=validate.Length(min=1))


class TextNoteSchema(Schema):
    """Schema for adding a note or comment."""

    content = fields.Str(required=True, validate=validate.Length(min=1, max=4000))
    is_internal = fields.Bool(load_default=True)


class CreateInvestigationSchema(Schema):
    """Schema for creating a structured investigation workspace."""

    incident_id = fields.Int(required=True)
    title = fields.Str(required=True, validate=validate.Length(min=3, max=255))
    objective = fields.Str(load_default="", validate=validate.Length(max=3000))
    hypothesis = fields.Str(load_default="", validate=validate.Length(max=3000))
    assigned_to = fields.Int(load_default=None, allow_none=True)


class UpdateInvestigationSchema(Schema):
    """Schema for updating investigation status, hypothesis, or conclusion."""

    status = fields.Str(
        load_default=None, allow_none=True, validate=validate.OneOf(VALID_INVESTIGATION_STATUSES)
    )
    objective = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=3000))
    hypothesis = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=3000))
    conclusion = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=5000))
    assigned_to = fields.Int(load_default=None, allow_none=True)


class CreateFindingSchema(Schema):
    """Schema for recording an investigation finding or hypothesis."""

    finding_type = fields.Str(required=True, validate=validate.OneOf(VALID_FINDING_TYPES))
    title = fields.Str(required=True, validate=validate.Length(min=3, max=255))
    description = fields.Str(required=True, validate=validate.Length(min=3, max=5000))
    supporting_event_ids = fields.List(fields.Int(), load_default=list)
    confidence = fields.Int(load_default=50, validate=validate.Range(min=0, max=100))


class CreateEvidenceSchema(Schema):
    """Schema for linking evidence to an investigation."""

    evidence_type = fields.Str(required=True, validate=validate.OneOf(VALID_EVIDENCE_TYPES))
    reference_id = fields.Str(required=True, validate=validate.Length(min=1, max=128))
    summary = fields.Str(load_default="", validate=validate.Length(max=2000))
    metadata_json = fields.Dict(load_default=dict)


class CreateCaseSchema(Schema):
    """Schema for creating a security case."""

    title = fields.Str(required=True, validate=validate.Length(min=3, max=255))
    description = fields.Str(load_default="", validate=validate.Length(max=5000))
    category = fields.Str(load_default="investigation", validate=validate.Length(min=2, max=64))
    severity = fields.Str(load_default="medium", validate=validate.OneOf(VALID_SEVERITIES))
    priority = fields.Str(load_default="p3", validate=validate.OneOf(VALID_PRIORITIES))
    owner_id = fields.Int(load_default=None, allow_none=True)
    collaborator_ids = fields.List(fields.Int(), load_default=list)
    incident_ids = fields.List(fields.Int(), load_default=list)
    due_at = fields.DateTime(load_default=None, allow_none=True)


class UpdateCaseSchema(Schema):
    """Schema for updating case metadata."""

    title = fields.Str(load_default=None, allow_none=True, validate=validate.Length(min=3, max=255))
    description = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=5000))
    severity = fields.Str(
        load_default=None, allow_none=True, validate=validate.OneOf(VALID_SEVERITIES)
    )
    priority = fields.Str(
        load_default=None, allow_none=True, validate=validate.OneOf(VALID_PRIORITIES)
    )
    collaborator_ids = fields.List(fields.Int(), load_default=None, allow_none=True)
    due_at = fields.DateTime(load_default=None, allow_none=True)


class UpdateCaseStatusSchema(Schema):
    """Schema for transitioning case status."""

    status = fields.Str(required=True, validate=validate.OneOf(VALID_CASE_STATUSES))
    closure_reason = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(max=2000)
    )
    final_summary = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(max=5000)
    )


class LinkIncidentsSchema(Schema):
    """Schema for linking incidents to a case."""

    incident_ids = fields.List(fields.Int(), required=True, validate=validate.Length(min=1))


class UpdateNotificationPrefsSchema(Schema):
    """Schema for updating user notification preferences."""

    in_app_enabled = fields.Bool(load_default=None, allow_none=True)
    notify_on_critical = fields.Bool(load_default=None, allow_none=True)
    notify_on_assignment = fields.Bool(load_default=None, allow_none=True)
    notify_on_status_change = fields.Bool(load_default=None, allow_none=True)
    notify_on_comments = fields.Bool(load_default=None, allow_none=True)
    notify_on_sla_breach = fields.Bool(load_default=None, allow_none=True)


class CreateSlaPolicySchema(Schema):
    """Schema for creating or updating an elapsed-time SLA policy."""

    name = fields.Str(required=True, validate=validate.Length(min=2, max=120))
    priority = fields.Str(required=True, validate=validate.OneOf(VALID_PRIORITIES))
    response_minutes = fields.Int(required=True, validate=validate.Range(min=5, max=43200))
    resolution_minutes = fields.Int(required=True, validate=validate.Range(min=15, max=129600))
    is_active = fields.Bool(load_default=True)


class UpdateSlaPolicySchema(Schema):
    """Schema for updating an SLA policy."""

    name = fields.Str(load_default=None, allow_none=True, validate=validate.Length(min=2, max=120))
    response_minutes = fields.Int(
        load_default=None, allow_none=True, validate=validate.Range(min=5, max=43200)
    )
    resolution_minutes = fields.Int(
        load_default=None, allow_none=True, validate=validate.Range(min=15, max=129600)
    )
    is_active = fields.Bool(load_default=None, allow_none=True)
