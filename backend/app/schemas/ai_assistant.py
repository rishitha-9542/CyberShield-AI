"""Marshmallow schemas for the AI Security Assistant."""

from marshmallow import Schema, fields, validate

VALID_PROVIDER_TYPES = ("local_grounded", "openai_compatible")


class CreateProviderConfigSchema(Schema):
    """Schema for configuring an AI provider."""

    name = fields.Str(required=True, validate=validate.Length(min=2, max=120))
    provider_type = fields.Str(
        load_default="local_grounded", validate=validate.OneOf(VALID_PROVIDER_TYPES)
    )
    model_name = fields.Str(
        load_default="cybershield-grounded-v1", validate=validate.Length(max=120)
    )
    endpoint_url = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=512))
    api_key = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=512))
    is_active = fields.Bool(load_default=True)


class CreateAISessionSchema(Schema):
    """Schema for creating an AI assistant conversation session."""

    title = fields.Str(
        load_default="SOC Assistant Session", validate=validate.Length(min=1, max=255)
    )


class AIChatSchema(Schema):
    """Schema for querying the AI Security Assistant."""

    session_id = fields.Int(load_default=None, allow_none=True)
    prompt = fields.Str(required=True, validate=validate.Length(min=2, max=2000))
    incident_id = fields.Int(load_default=None, allow_none=True)
    alert_id = fields.Int(load_default=None, allow_none=True)
