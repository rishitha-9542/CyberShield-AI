"""Marshmallow schemas for log source management and log ingestion."""

from marshmallow import Schema, fields, validate

VALID_SOURCE_TYPES = (
    "linux_system",
    "windows_event",
    "application",
    "authentication",
    "network_security",
)
VALID_PARSER_TYPES = ("json", "syslog", "linux_auth", "windows_event", "generic_app")


class CreateLogSourceSchema(Schema):
    """Schema for creating an authorized log source."""

    name = fields.Str(
        required=True,
        validate=[
            validate.Length(min=2, max=120),
            validate.Regexp(r"^[a-zA-Z0-9_.\-\s]+$"),
        ],
    )
    source_type = fields.Str(required=True, validate=validate.OneOf(VALID_SOURCE_TYPES))
    parser_type = fields.Str(load_default="json", validate=validate.OneOf(VALID_PARSER_TYPES))
    description = fields.Str(load_default="", validate=validate.Length(max=255))
    config_json = fields.Dict(load_default=dict)
    allowed_roles = fields.List(
        fields.Str(), load_default=lambda: ["admin", "security_engineer", "security_analyst"]
    )


class UpdateLogSourceSchema(Schema):
    """Schema for updating an existing log source."""

    description = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=255))
    parser_type = fields.Str(
        load_default=None, allow_none=True, validate=validate.OneOf(VALID_PARSER_TYPES)
    )
    is_active = fields.Bool(load_default=None, allow_none=True)
    connection_status = fields.Str(
        load_default=None,
        allow_none=True,
        validate=validate.OneOf(("pending", "healthy", "degraded", "inactive")),
    )
    config_json = fields.Dict(load_default=None, allow_none=True)


class LogIngestSchema(Schema):
    """Schema for authenticated REST batch log ingestion."""

    source_id = fields.Int(load_default=None, allow_none=True)
    ingest_mode = fields.Str(
        load_default="rest_json",
        validate=validate.OneOf(("rest_json", "syslog")),
    )
    idempotency_key = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(min=4, max=128)
    )
    events = fields.List(fields.Raw(), required=True, validate=validate.Length(min=1))
