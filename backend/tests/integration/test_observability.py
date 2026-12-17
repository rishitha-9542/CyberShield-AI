"""Integration tests for Phase 8 PR #23 Observability, Readiness & Performance."""

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.services.observability_service import reset_observability_metrics
from app.utils.security import hash_password

STRONG_PW = "Phase8Observability!2026#"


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


def test_request_correlation_headers_readiness_and_metrics(client, app):
    """Test X-Request-ID/X-Correlation-ID propagation, readiness probe, and real metrics."""
    reset_observability_metrics()
    with app.app_context():
        _create_user("viewer@cs.local", "viewer1", "viewer")

    # Readiness probe succeeds with healthy DB
    ready = client.get(
        "/api/v1/observability/ready",
        headers={"X-Request-ID": "req-trace-123", "X-Correlation-ID": "corr-abc-999"},
    )
    assert ready.status_code == 200
    assert ready.headers["X-Request-ID"] == "req-trace-123"
    assert ready.headers["X-Correlation-ID"] == "corr-abc-999"
    assert ready.get_json()["data"]["database"]["status"] == "healthy"

    # Unauthenticated metrics rejected
    assert client.get("/api/v1/observability/metrics").status_code == 401

    viewer_h = _auth_headers(client, "viewer@cs.local")
    metrics = client.get("/api/v1/observability/metrics", headers=viewer_h)
    assert metrics.status_code == 200
    data = metrics.get_json()["data"]
    assert data["api"]["requests_total"] >= 3
    assert data["database"]["status"] == "healthy"
    assert "ingestion" in data
    assert "ml" in data
    assert "integrations" in data
