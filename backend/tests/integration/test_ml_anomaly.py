"""Integration and unit tests for Phase 6 PR #11 ML Anomaly Detection Engine."""

from types import SimpleNamespace

from app.extensions import db
from app.ml.features import extract_event_features
from app.models.ml import AnomalyDetectionResult
from app.models.rbac import Role
from app.models.user import User
from app.tasks.ml_tasks import infer_anomaly_batch_task
from app.utils.security import hash_password

STRONG_PW = "Phase6MLTest!2026#"


def _create_user(email: str, username: str, role_name: str) -> User:
    role = Role.query.filter_by(name=role_name).first()
    user = User(
        email=email,
        username=username,
        full_name=username,
        password_hash=hash_password(STRONG_PW),
        roles=[role],
    )
    db.session.add(user)
    db.session.commit()
    return user


def _auth_headers(client, email: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW})
    return {"Authorization": f"Bearer {res.get_json()['data']['access_token']}"}


def test_feature_extractor_handles_missing_and_malformed_fields():
    """Feature extractor safely handles None and missing attributes."""
    malformed = SimpleNamespace(severity=None, event_timestamp=None, raw_event=None)
    vec = extract_event_features(malformed)
    assert len(vec) == 9
    assert all(isinstance(v, float) for v in vec)


def test_ml_training_evaluation_inference_explainability_and_rbac(client, app, tmp_path):
    """End-to-end IsolationForest training, versioning, inference, and anti-IDOR."""
    app.config["MODEL_REGISTRY_DIR"] = str(tmp_path / "models_store")

    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("viewer@cs.local", "viewer1", "viewer")

    eng_h = _auth_headers(client, "eng@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Viewer cannot train models
    assert client.post("/api/v1/ml/train", headers=viewer_h, json={}).status_code == 403

    # Create source and ingest 15 events (normal + outlier)
    src = client.post(
        "/api/v1/sources",
        headers=eng_h,
        json={
            "name": "ml-telemetry",
            "source_type": "authentication",
            "parser_type": "json",
            "allowed_roles": ["security_engineer"],
        },
    ).get_json()["data"]["source"]

    events = [
        {
            "timestamp": f"2026-12-17T09:{i:02d}:00Z",
            "hostname": "app-01",
            "source_ip": "10.0.0.10",
            "username": "alice",
            "event_category": "authentication",
            "event_action": "login_success",
            "severity": "info",
        }
        for i in range(14)
    ] + [
        {
            "timestamp": "2026-12-17T23:59:00Z",
            "hostname": "db-01",
            "event_category": "network",
            "event_action": "unexpected_large_transfer",
            "severity": "critical",
            "payload": "X" * 3000,
        }
    ]
    client.post(
        "/api/v1/logs/ingest",
        headers={"X-Source-Key": src["ingest_key"]},
        json={"events": events},
    )

    # Train IsolationForest
    train_res = client.post(
        "/api/v1/ml/train",
        headers=eng_h,
        json={"contamination": 0.1, "source_id": src["id"]},
    )
    assert train_res.status_code == 202
    model_id = train_res.get_json()["data"]["model_id"]

    models_res = client.get("/api/v1/ml/models", headers=eng_h)
    assert models_res.status_code == 200
    model_info = models_res.get_json()["data"]["models"][0]
    assert len(model_info["versions"]) == 1
    assert model_info["versions"][0]["metrics"]["train_samples"] == 12
    assert model_info["versions"][0]["metrics"]["eval_samples"] == 3

    # Update threshold
    thresh_res = client.patch(
        f"/api/v1/ml/models/{model_id}/threshold",
        headers=eng_h,
        json={"anomaly_threshold": 0.0},
    )
    assert thresh_res.status_code == 200

    # Run inference
    infer_res = client.post(
        "/api/v1/ml/infer",
        headers=eng_h,
        json={"model_id": model_id, "source_id": src["id"]},
    )
    assert infer_res.status_code == 200
    assert infer_res.get_json()["data"]["evaluated"] == 15

    # Idempotent Celery re-run evaluates 0 new events
    with app.app_context():
        rerun = infer_anomaly_batch_task.run(model_id, src["id"])
        assert rerun["evaluated"] == 0
        assert AnomalyDetectionResult.query.count() == 15

    # Anomalies endpoint includes explanation and respects anti-IDOR
    anom_res = client.get("/api/v1/ml/anomalies", headers=eng_h)
    assert anom_res.status_code == 200
    anomalies = anom_res.get_json()["data"]["anomalies"]
    assert len(anomalies) == 15
    assert "not confirmed attacks" in anomalies[0]["explanation"]
    assert len(anomalies[0]["contributing_features"]) > 0

    # Viewer without source access sees 0 anomalies (anti-IDOR)
    assert (
        client.get("/api/v1/ml/anomalies", headers=viewer_h).get_json()["data"]["anomalies"] == []
    )
    assert client.get("/api/v1/ml/trends", headers=eng_h).status_code == 200
