"""Marshmallow schemas for Cross-Source Event Correlation."""

from marshmallow import Schema, fields, validate

ALLOWED_GROUP_FIELDS = ("source_ip", "destination_ip", "username", "hostname", "event_category")
VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")


class CreateCorrelationRuleSchema(Schema):
    """Schema for creating a cross-source correlation rule."""

    name = fields.Str(required=True, validate=validate.Length(min=3, max=150))
    description = fields.Str(load_default="", validate=validate.Length(max=1000))
    group_by_field = fields.Str(required=True, validate=validate.OneOf(ALLOWED_GROUP_FIELDS))
    window_minutes = fields.Int(load_default=30, validate=validate.Range(min=1, max=1440))
    min_distinct_sources = fields.Int(load_default=2, validate=validate.Range(min=2, max=20))
    min_events = fields.Int(load_default=2, validate=validate.Range(min=2, max=500))
    severity = fields.Str(load_default="high", validate=validate.OneOf(VALID_SEVERITIES))
    is_enabled = fields.Bool(load_default=True)


class RunCorrelationSchema(Schema):
    """Schema for triggering cross-source correlation over authorized sources."""

    window_hours = fields.Int(load_default=24, validate=validate.Range(min=1, max=168))
