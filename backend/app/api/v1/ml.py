"""ML Anomaly Detection REST API endpoints."""

from collections import defaultdict
import csv
import io
import json
from flask import Blueprint, Response, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.ml.anomaly_service import get_or_create_default_model, run_inference_on_events
from app.models.logs import LogSource
from app.models.ml import AnomalyDetectionResult, MLModel, MLModelVersion, ModelTrainingRun
from app.schemas.ml import RunInferenceSchema, TrainModelSchema, UpdateThresholdSchema
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import get_accessible_source_ids, user_can_access_source
from app.tasks.ml_tasks import dispatch_ml_training
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

ml_bp = Blueprint("ml", __name__, url_prefix="/ml")


def _serialize_model(m: MLModel) -> dict:
    versions = (
        MLModelVersion.query.filter_by(model_id=m.id).order_by(MLModelVersion.id.desc()).all()
    )
    return {
        "id": m.id,
        "name": m.name,
        "algorithm": m.algorithm,
        "description": m.description,
        "anomaly_threshold": m.anomaly_threshold,
        "active_version_id": m.active_version_id,
        "versions": [
            {
                "id": v.id,
                "version": v.version,
                "feature_names": v.feature_names,
                "metrics": v.metrics_json,
                "is_active": v.is_active,
                "trained_at": v.trained_at.isoformat() if v.trained_at else None,
            }
            for v in versions
        ],
    }


@ml_bp.get("/models")
@require_permissions("ml:read")
def list_models():
    """List registered ML anomaly detection models and versions."""
    get_or_create_default_model()
    models = MLModel.query.order_by(MLModel.id.asc()).all()
    runs = ModelTrainingRun.query.order_by(ModelTrainingRun.id.desc()).limit(10).all()
    return success_response(
        data={
            "models": [_serialize_model(m) for m in models],
            "recent_runs": [
                {
                    "id": r.id,
                    "run_uuid": r.run_uuid,
                    "model_id": r.model_id,
                    "status": r.status,
                    "sample_count": r.sample_count,
                    "contamination": r.contamination,
                    "error_message": r.error_message,
                    "started_at": r.started_at.isoformat() if r.started_at else None,
                    "completed_at": r.completed_at.isoformat() if r.completed_at else None,
                }
                for r in runs
            ],
        },
        status_code=200,
    )


@ml_bp.post("/train")
@require_permissions("ml:write")
def train_model():
    """Trigger IsolationForest training on authorized normalized events."""
    payload = request.get_json(silent=True) or {}
    try:
        data = TrainModelSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    model = (
        db.session.get(MLModel, data["model_id"])
        if data.get("model_id")
        else get_or_create_default_model()
    )
    if not model:
        return error_response("NOT_FOUND", "ML model not found", 404)

    source_id = data.get("source_id")
    if source_id is not None:
        src = db.session.get(LogSource, source_id)
        if not src:
            return error_response("NOT_FOUND", "Log source not found", 404)
        if not user_can_access_source(g.current_user, src, require_write=False):
            return error_response("FORBIDDEN", "Not authorized for this log source", 403)

    try:
        result = dispatch_ml_training(
            model_id=model.id,
            contamination=data["contamination"],
            source_id=source_id,
            triggered_by_id=g.current_user.id,
            actor_email=g.current_user.email,
        )
    except ValueError as exc:
        return error_response("TRAINING_ERROR", str(exc), 400)
    return success_response(data={"training": result, "model_id": model.id}, status_code=202)


@ml_bp.patch("/models/<int:model_id>/threshold")
@require_permissions("ml:write")
def update_threshold(model_id: int):
    """Update the anomaly score decision threshold for a model."""
    model = db.session.get(MLModel, model_id)
    if not model:
        return error_response("NOT_FOUND", "ML model not found", 404)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateThresholdSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    model.anomaly_threshold = data["anomaly_threshold"]
    db.session.commit()
    record_audit_event(
        event_type="ml.threshold.updated",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="ml_model",
        resource_id=model.id,
        details={"anomaly_threshold": model.anomaly_threshold},
    )
    return success_response(data={"model": _serialize_model(model)}, status_code=200)


@ml_bp.post("/infer")
@require_permissions("ml:write")
def infer_anomalies():
    """Run anomaly detection inference over authorized normalized events."""
    payload = request.get_json(silent=True) or {}
    try:
        data = RunInferenceSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    model = (
        db.session.get(MLModel, data["model_id"])
        if data.get("model_id")
        else get_or_create_default_model()
    )
    if not model:
        return error_response("NOT_FOUND", "ML model not found", 404)

    source_id = data.get("source_id")
    if source_id is not None:
        src = db.session.get(LogSource, source_id)
        if not src:
            return error_response("NOT_FOUND", "Log source not found", 404)
        if not user_can_access_source(g.current_user, src, require_write=False):
            return error_response("FORBIDDEN", "Not authorized for this log source", 403)

    try:
        res = run_inference_on_events(model_id=model.id, source_id=source_id, limit=data["limit"])
    except ValueError as exc:
        return error_response("INFERENCE_ERROR", str(exc), 400)
    return success_response(data=res, status_code=200)


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _serialize_anomaly(r: AnomalyDetectionResult) -> dict:
    return {
        "id": r.id,
        "result_uuid": r.result_uuid,
        "model_id": r.model_id,
        "model_version_id": r.model_version_id,
        "event_id": r.event_id,
        "source_id": r.source_id,
        "anomaly_score": r.anomaly_score,
        "is_anomaly": r.is_anomaly,
        "contributing_features": r.contributing_features,
        "explanation": r.explanation,
        "evaluated_at": r.evaluated_at.isoformat() if r.evaluated_at else None,
    }


def _build_anomalies_query():
    """Build RBAC-scoped AnomalyDetectionResult query."""
    only_flagged = request.args.get("only_anomalies", "false").lower() == "true"
    query = AnomalyDetectionResult.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        query = query.filter(AnomalyDetectionResult.source_id.in_(accessible_ids))
    if only_flagged:
        query = query.filter(AnomalyDetectionResult.is_anomaly.is_(True))
    return query.order_by(AnomalyDetectionResult.id.desc())


@ml_bp.get("/anomalies")
@require_permissions("ml:read")
def list_anomalies():
    """List ML anomaly inference results scoped to user's accessible sources."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    query = _build_anomalies_query()

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={"anomalies": [_serialize_anomaly(r) for r in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@ml_bp.get("/anomalies/export")
@require_permissions("ml:read")
def export_anomalies():
    """Export authorized ML anomaly results as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    rows = _build_anomalies_query().limit(limit).all()
    serialized = [_serialize_anomaly(r) for r in rows]

    record_audit_event(
        event_type="ml.anomalies.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="anomaly_detection_result",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"anomalies": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=ml-anomalies.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "model_id", "event_id", "source_id", "anomaly_score", "is_anomaly", "evaluated_at"]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("model_id")),
                _safe_csv_cell(item.get("event_id")),
                _safe_csv_cell(item.get("source_id")),
                _safe_csv_cell(item.get("anomaly_score")),
                _safe_csv_cell(item.get("is_anomaly")),
                _safe_csv_cell(item.get("evaluated_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=ml-anomalies.csv"},
    )


@ml_bp.get("/trends")
@require_permissions("ml:read")
def anomaly_trends():
    """Return anomaly score and count trends for visualization."""
    query = AnomalyDetectionResult.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        query = query.filter(AnomalyDetectionResult.source_id.in_(accessible_ids))

    rows = query.order_by(AnomalyDetectionResult.evaluated_at.asc()).limit(500).all()
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "anomalies": 0})
    for r in rows:
        bucket = r.evaluated_at.strftime("%Y-%m-%d %H:00") if r.evaluated_at else "unknown"
        buckets[bucket]["total"] += 1
        if r.is_anomaly:
            buckets[bucket]["anomalies"] += 1

    trends = [{"hour": k, **v} for k, v in sorted(buckets.items())]
    return success_response(
        data={
            "total_evaluated": len(rows),
            "total_anomalies": sum(1 for r in rows if r.is_anomaly),
            "trends": trends,
        },
        status_code=200,
    )


@ml_bp.get("/summary")
@require_permissions("ml:read")
def ml_summary():
    """Return ML model registry, training run, and RBAC-scoped anomaly summary."""
    models = MLModel.query.all()
    active_models = sum(1 for m in models if m.active_version_id is not None)
    total_versions = MLModelVersion.query.count()

    runs = ModelTrainingRun.query.all()
    runs_by_status: dict[str, int] = {}
    for run in runs:
        st = (run.status or "unknown").lower()
        runs_by_status[st] = runs_by_status.get(st, 0) + 1

    result_query = AnomalyDetectionResult.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        result_query = result_query.filter(AnomalyDetectionResult.source_id.in_(accessible_ids))

    total_evaluated = result_query.count()
    anomaly_count = result_query.filter(AnomalyDetectionResult.is_anomaly.is_(True)).count()
    anomaly_rate = round((anomaly_count / total_evaluated) * 100, 2) if total_evaluated else 0.0

    return success_response(
        data={
            "total_models": len(models),
            "active_models": active_models,
            "total_versions": total_versions,
            "total_training_runs": len(runs),
            "training_runs_by_status": runs_by_status,
            "total_evaluated": total_evaluated,
            "anomaly_count": anomaly_count,
            "anomaly_rate_percent": anomaly_rate,
        },
        status_code=200,
    )
