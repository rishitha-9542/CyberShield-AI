"""Scikit-learn IsolationForest training, evaluation, versioning, and inference service."""

from datetime import datetime, timezone
import os
from typing import Any

import joblib
import numpy as np
from flask import current_app
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.extensions import db
from app.ml.features import FEATURE_NAMES, build_feature_matrix
from app.models.logs import SecurityEvent
from app.models.ml import AnomalyDetectionResult, MLModel, MLModelVersion, ModelTrainingRun
from app.services.audit_service import record_audit_event


def get_or_create_default_model() -> MLModel:
    """Ensure a default IsolationForest anomaly model record exists."""
    model = MLModel.query.filter_by(name="IsolationForest-Telemetry-v1").first()
    if not model:
        model = MLModel(
            name="IsolationForest-Telemetry-v1",
            algorithm="IsolationForest",
            description="Unsupervised telemetry anomaly detector over normalized security events.",
            anomaly_threshold=-0.05,
        )
        db.session.add(model)
        db.session.commit()
    return model


def train_anomaly_model(
    model_id: int,
    contamination: float = 0.05,
    source_id: int | None = None,
    triggered_by_id: int | None = None,
    actor_email: str | None = None,
) -> ModelTrainingRun:
    """
    Train and evaluate an IsolationForest pipeline with strict train/eval split.

    Prevents data leakage by fitting StandardScaler + IsolationForest exclusively on X_train.
    """
    model = db.session.get(MLModel, model_id)
    if not model:
        raise ValueError(f"MLModel {model_id} not found")

    run = ModelTrainingRun(
        model_id=model.id,
        status="running",
        contamination=contamination,
        triggered_by=triggered_by_id,
    )
    db.session.add(run)
    db.session.commit()

    try:
        query = SecurityEvent.query.order_by(SecurityEvent.id.desc())
        if source_id is not None:
            query = query.filter(SecurityEvent.source_id == source_id)
        events = query.limit(5000).all()

        if len(events) < 10:
            raise ValueError("At least 10 normalized security events are required for training")

        X = build_feature_matrix(events)
        X_train, X_eval = train_test_split(X, test_size=0.2, random_state=42)

        pipeline = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "detector",
                    IsolationForest(
                        n_estimators=100,
                        contamination=contamination,
                        random_state=42,
                    ),
                ),
            ]
        )
        pipeline.fit(X_train)

        eval_scores = pipeline.decision_function(X_eval)
        eval_preds = pipeline.predict(X_eval)
        eval_anomaly_rate = float(np.mean(eval_preds == -1))

        # Compute training feature means/stds for explainability
        means = np.mean(X_train, axis=0)
        stds = np.where(np.std(X_train, axis=0) > 1e-6, np.std(X_train, axis=0), 1.0)
        feature_stats = {
            name: {"mean": round(float(m), 4), "std": round(float(s), 4)}
            for name, m, s in zip(FEATURE_NAMES, means, stds)
        }

        version_num = MLModelVersion.query.filter_by(model_id=model.id).count() + 1
        version_str = f"v{version_num}.0"

        registry_dir = os.path.abspath(current_app.config["MODEL_REGISTRY_DIR"])
        os.makedirs(registry_dir, exist_ok=True)
        artifact_path = os.path.join(registry_dir, f"model_{model.id}_{version_str}.joblib")
        joblib.dump(pipeline, artifact_path)

        MLModelVersion.query.filter_by(model_id=model.id, is_active=True).update(
            {"is_active": False}
        )
        version_rec = MLModelVersion(
            model_id=model.id,
            version=version_str,
            artifact_path=artifact_path,
            feature_names=FEATURE_NAMES,
            feature_stats=feature_stats,
            metrics_json={
                "train_samples": int(len(X_train)),
                "eval_samples": int(len(X_eval)),
                "eval_anomaly_rate": round(eval_anomaly_rate, 4),
                "eval_score_mean": round(float(np.mean(eval_scores)), 4),
                "eval_score_min": round(float(np.min(eval_scores)), 4),
                "contamination": contamination,
            },
            is_active=True,
        )
        db.session.add(version_rec)
        db.session.flush()

        model.active_version_id = version_rec.id
        run.version_id = version_rec.id
        run.status = "completed"
        run.sample_count = len(events)
        run.completed_at = datetime.now(timezone.utc)
        db.session.commit()

        record_audit_event(
            event_type="ml.model.trained",
            outcome="success",
            actor_id=triggered_by_id,
            actor_email=actor_email,
            resource_type="ml_model",
            resource_id=model.id,
            details={"version": version_str, "sample_count": len(events)},
        )
        return run
    except Exception as exc:
        run.status = "failed"
        run.error_message = str(exc)
        run.completed_at = datetime.now(timezone.utc)
        db.session.commit()
        raise


def _explain_features(vec: list[float], feature_stats: dict[str, Any]) -> list[dict[str, Any]]:
    """Rank top contributing features by absolute z-score deviation from training baseline."""
    contributions = []
    for name, val in zip(FEATURE_NAMES, vec):
        stats = feature_stats.get(name, {"mean": 0.0, "std": 1.0})
        mean = float(stats.get("mean", 0.0))
        std = float(stats.get("std", 1.0)) or 1.0
        z_score = round((val - mean) / std, 3)
        contributions.append(
            {"feature": name, "value": val, "baseline_mean": mean, "z_score": z_score}
        )
    contributions.sort(key=lambda x: abs(x["z_score"]), reverse=True)
    return contributions[:4]


def run_inference_on_events(
    model_id: int,
    event_ids: list[int] | None = None,
    source_id: int | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """Run idempotent IsolationForest inference on normalized events."""
    model = db.session.get(MLModel, model_id)
    if not model or not model.active_version_id:
        raise ValueError("No active trained model version available")

    version = db.session.get(MLModelVersion, model.active_version_id)
    if not version or not os.path.exists(version.artifact_path):
        raise ValueError("Model artifact file not found")

    pipeline: Pipeline = joblib.load(version.artifact_path)

    query = SecurityEvent.query
    if event_ids:
        query = query.filter(SecurityEvent.id.in_(event_ids))
    if source_id is not None:
        query = query.filter(SecurityEvent.source_id == source_id)
    events = query.order_by(SecurityEvent.id.desc()).limit(limit).all()

    if not events:
        return {"evaluated": 0, "anomalies_flagged": 0}

    existing_ids = {
        r[0]
        for r in db.session.query(AnomalyDetectionResult.event_id)
        .filter(
            AnomalyDetectionResult.model_version_id == version.id,
            AnomalyDetectionResult.event_id.in_([e.id for e in events]),
        )
        .all()
    }

    pending = [e for e in events if e.id not in existing_ids]
    if not pending:
        return {"evaluated": 0, "anomalies_flagged": 0}

    X = build_feature_matrix(pending)
    scores = pipeline.decision_function(X)

    flagged = 0
    for ev, vec, score in zip(pending, X.tolist(), scores.tolist()):
        is_anom = float(score) < float(model.anomaly_threshold)
        if is_anom:
            flagged += 1
        top_feats = _explain_features(vec, version.feature_stats or {})
        top_names = ", ".join(f"{f['feature']} (z={f['z_score']})" for f in top_feats[:2])
        explanation = (
            f"Anomaly score {score:.4f} (threshold {model.anomaly_threshold:.4f}). "
            f"Top deviating features: {top_names}. "
            "Statistical anomalies are triage indicators and not confirmed attacks."
        )
        db.session.add(
            AnomalyDetectionResult(
                model_id=model.id,
                model_version_id=version.id,
                event_id=ev.id,
                source_id=ev.source_id,
                anomaly_score=round(float(score), 4),
                is_anomaly=is_anom,
                contributing_features=top_feats,
                explanation=explanation,
            )
        )
    db.session.commit()
    return {"evaluated": len(pending), "anomalies_flagged": flagged}
