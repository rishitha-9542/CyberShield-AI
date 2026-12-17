"""Marshmallow schemas for ML Anomaly Detection endpoints."""

from marshmallow import Schema, fields, validate


class TrainModelSchema(Schema):
    """Schema for triggering IsolationForest training."""

    model_id = fields.Int(load_default=None, allow_none=True)
    contamination = fields.Float(load_default=0.05, validate=validate.Range(min=0.001, max=0.5))
    source_id = fields.Int(load_default=None, allow_none=True)


class UpdateThresholdSchema(Schema):
    """Schema for configuring anomaly decision threshold."""

    anomaly_threshold = fields.Float(required=True, validate=validate.Range(min=-1.0, max=1.0))


class RunInferenceSchema(Schema):
    """Schema for running inference on normalized events."""

    model_id = fields.Int(load_default=None, allow_none=True)
    source_id = fields.Int(load_default=None, allow_none=True)
    limit = fields.Int(load_default=100, validate=validate.Range(min=1, max=1000))
