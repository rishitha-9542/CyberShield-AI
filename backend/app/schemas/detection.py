"""Marshmallow schemas for Phase 4 detection rules, alerts, and monitoring."""

import re
from marshmallow import Schema, ValidationError, fields, validate, validates_schema

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_RULE_TYPES = ("match", "threshold", "correlation")
VALID_ALERT_STATUSES = ("new", "acknowledged", "investigating", "resolved", "false_positive")
ALLOWED_EVENT_FIELDS = {
    "event_category",
    "event_action",
    "severity",
    "hostname",
    "source_ip",
    "destination_ip",
    "username",
    "protocol",
    "raw_event",
}
ALLOWED_OPERATORS = {"eq", "neq", "in", "not_in", "contains", "icontains", "startswith", "regex"}


class RuleConditionItemSchema(Schema):
    """Single safe field-matching predicate."""

    field = fields.Str(required=True, validate=validate.OneOf(sorted(ALLOWED_EVENT_FIELDS)))
    operator = fields.Str(required=True, validate=validate.OneOf(sorted(ALLOWED_OPERATORS)))
    value = fields.Raw(required=True)

    @validates_schema
    def validate_operator_value(self, data, **kwargs):
        op = data["operator"]
        val = data["value"]
        if op in ("in", "not_in") and not isinstance(val, list):
            raise ValidationError("Operators 'in' and 'not_in' require a list value", "value")
        if op == "regex":
            if not isinstance(val, str) or len(val) > 200:
                raise ValidationError("Regex pattern must be a string <= 200 chars", "value")
            try:
                re.compile(val)
            except re.error as exc:
                raise ValidationError(f"Invalid regex pattern: {exc.msg}", "value") from exc


class ThresholdConfigSchema(Schema):
    """Windowed count threshold configuration."""

    count = fields.Int(required=True, validate=validate.Range(min=2, max=10000))
    window_minutes = fields.Int(required=True, validate=validate.Range(min=1, max=1440))
    group_by = fields.List(
        fields.Str(validate=validate.OneOf(sorted(ALLOWED_EVENT_FIELDS))),
        load_default=lambda: ["source_ip"],
    )


class CorrelationConfigSchema(Schema):
    """Multi-event sequence correlation configuration."""

    sequence_actions = fields.List(
        fields.Str(validate=validate.Length(min=1, max=64)),
        required=True,
        validate=validate.Length(min=2, max=5),
    )
    window_minutes = fields.Int(required=True, validate=validate.Range(min=1, max=1440))
    group_by = fields.List(
        fields.Str(validate=validate.OneOf(sorted(ALLOWED_EVENT_FIELDS))),
        load_default=lambda: ["source_ip"],
    )


class RuleDefinitionSchema(Schema):
    """Validated structured rule definition (never uses eval)."""

    logic = fields.Str(load_default="AND", validate=validate.OneOf(("AND", "OR")))
    conditions = fields.List(
        fields.Nested(RuleConditionItemSchema),
        required=True,
        validate=validate.Length(min=1, max=20),
    )
    threshold = fields.Nested(ThresholdConfigSchema, load_default=None, allow_none=True)
    correlation = fields.Nested(CorrelationConfigSchema, load_default=None, allow_none=True)


class CreateRuleSchema(Schema):
    """Schema for creating a detection rule."""

    name = fields.Str(required=True, validate=validate.Length(min=3, max=150))
    description = fields.Str(load_default="", validate=validate.Length(max=1000))
    category = fields.Str(required=True, validate=validate.Length(min=2, max=64))
    severity = fields.Str(required=True, validate=validate.OneOf(VALID_SEVERITIES))
    rule_type = fields.Str(load_default="match", validate=validate.OneOf(VALID_RULE_TYPES))
    is_enabled = fields.Bool(load_default=True)
    mitre_tactic = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=64))
    mitre_technique = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(max=32)
    )
    confidence = fields.Int(load_default=75, validate=validate.Range(min=1, max=100))
    condition_json = fields.Nested(RuleDefinitionSchema, required=True)

    @validates_schema
    def validate_rule_type_requirements(self, data, **kwargs):
        rtype = data.get("rule_type", "match")
        cond = data.get("condition_json", {})
        if rtype == "threshold" and not cond.get("threshold"):
            raise ValidationError(
                "Threshold rules require condition_json.threshold", "condition_json"
            )
        if rtype == "correlation" and not cond.get("correlation"):
            raise ValidationError(
                "Correlation rules require condition_json.correlation", "condition_json"
            )


class UpdateRuleSchema(Schema):
    """Schema for updating a detection rule."""

    description = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=1000))
    category = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(min=2, max=64)
    )
    severity = fields.Str(
        load_default=None, allow_none=True, validate=validate.OneOf(VALID_SEVERITIES)
    )
    is_enabled = fields.Bool(load_default=None, allow_none=True)
    confidence = fields.Int(
        load_default=None, allow_none=True, validate=validate.Range(min=1, max=100)
    )
    condition_json = fields.Nested(RuleDefinitionSchema, load_default=None, allow_none=True)


class UpdateAlertStatusSchema(Schema):
    """Schema for transitioning an alert status."""

    status = fields.Str(required=True, validate=validate.OneOf(VALID_ALERT_STATUSES))
    resolution_notes = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(max=2000)
    )


class AssignAlertSchema(Schema):
    """Schema for assigning an alert to an authorized user."""

    assigned_to = fields.Int(required=True, allow_none=True)


class CreateAlertNoteSchema(Schema):
    """Schema for adding an analyst investigation note."""

    content = fields.Str(required=True, validate=validate.Length(min=1, max=2000))
