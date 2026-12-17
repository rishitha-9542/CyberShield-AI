"""Marshmallow schemas for Threat Intelligence feeds and IOC management."""

from marshmallow import Schema, fields, validate

VALID_IOC_TYPES = ("ip", "domain", "url", "sha256", "md5")
VALID_FEED_FORMATS = ("stix2", "json", "csv")
VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")


class CreateFeedSchema(Schema):
    """Schema for configuring a Threat Intelligence feed."""

    name = fields.Str(required=True, validate=validate.Length(min=2, max=120))
    feed_format = fields.Str(load_default="stix2", validate=validate.OneOf(VALID_FEED_FORMATS))
    feed_url = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=512))
    description = fields.Str(load_default="", validate=validate.Length(max=1000))
    api_key = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=512))
    is_enabled = fields.Bool(load_default=True)


class SyncFeedPayloadSchema(Schema):
    """Schema for synchronizing a feed from provided STIX2/JSON/CSV payload."""

    raw_content = fields.Str(load_default=None, allow_none=True)


class CreateIocSchema(Schema):
    """Schema for creating or updating a normalized IOC."""

    ioc_type = fields.Str(required=True, validate=validate.OneOf(VALID_IOC_TYPES))
    value = fields.Str(required=True, validate=validate.Length(min=3, max=512))
    confidence = fields.Int(load_default=75, validate=validate.Range(min=1, max=100))
    severity = fields.Str(load_default="medium", validate=validate.OneOf(VALID_SEVERITIES))
    source_name = fields.Str(load_default="manual", validate=validate.Length(min=1, max=120))
    tags = fields.List(fields.Str(validate=validate.Length(max=32)), load_default=list)
    expires_in_days = fields.Int(
        load_default=30, allow_none=True, validate=validate.Range(min=1, max=3650)
    )


class MatchEventsSchema(Schema):
    """Schema for running IOC matching against normalized events."""

    source_id = fields.Int(load_default=None, allow_none=True)
    limit = fields.Int(load_default=500, validate=validate.Range(min=1, max=2000))
