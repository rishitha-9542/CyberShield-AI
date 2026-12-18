"""Tests for GET /api/v1/ml/summary."""

from datetime import timedelta

from app.extensions import db
from app.models.ml import MLModel, MLModelVersion, ModelTrainingRun
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import create_jwt_token


def test_ml_summary_requires_auth_and_aggregates(app, client):
    """Ensure ML summary enforces auth and returns model, run, and anomaly metrics."""
    unauth = client.get("/api/v1/ml/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="ml-summary@cybershield.local",
            username="ml_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        model = MLModel(
            name="iforest-summary-test",
            algorithm="IsolationForest",
            anomaly_threshold=-0.05,
            created_by=user.id,
        )
        db.session.add(model)
        db.session.flush()

        ver = MLModelVersion(
            model_id=model.id,
            version="v1.0.0",
            artifact_path="/tmp/iforest_v1.joblib",
            is_active=True,
        )
        db.session.add(ver)
        db.session.flush()
        model.active_version_id = ver.id

        db.session.add_all(
            [
                ModelTrainingRun(
                    model_id=model.id,
                    version_id=ver.id,
                    status="completed",
                    sample_count=200,
                    triggered_by=user.id,
                ),
                ModelTrainingRun(
                    model_id=model.id,
                    status="failed",
                    sample_count=0,
                    triggered_by=user.id,
                    error_message="Insufficient samples",
                ),
            ]
        )
        db.session.commit()
        token, _, _ = create_jwt_token(
            user_id=user.id,
            token_type="access",
            expires_delta=timedelta(minutes=15),
        )

    resp = client.get(
        "/api/v1/ml/summary",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["total_models"] == 1
    assert data["active_models"] == 1
    assert data["total_versions"] == 1
    assert data["total_training_runs"] == 2
    assert data["training_runs_by_status"] == {"completed": 1, "failed": 1}
    assert data["total_evaluated"] == 0
    assert data["anomaly_count"] == 0
    assert data["anomaly_rate_percent"] == 0.0
