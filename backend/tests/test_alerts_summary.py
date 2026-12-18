"""Tests for GET /api/v1/alerts/summary."""

from datetime import timedelta

from app.extensions import db
from app.models.detection import Alert
from app.models.logs import LogSource
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import create_jwt_token


def test_alerts_summary_requires_auth_and_aggregates(app, client):
    """Ensure alerts summary enforces auth and returns triage queue metrics."""
    unauth = client.get("/api/v1/alerts/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="alerts-summary@cybershield.local",
            username="alerts_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        source = LogSource(
            name="alert-summary-src",
            source_type="linux_auth",
            owner_id=user.id,
        )
        db.session.add(source)
        db.session.flush()

        db.session.add_all(
            [
                Alert(
                    fingerprint="fp-alert-sum-1",
                    title="Repeated SSH failure",
                    severity="high",
                    status="new",
                    category="authentication",
                    source_id=source.id,
                    assigned_to=None,
                    hit_count=5,
                ),
                Alert(
                    fingerprint="fp-alert-sum-2",
                    title="Benign scanner noise",
                    severity="low",
                    status="false_positive",
                    category="network",
                    source_id=source.id,
                    assigned_to=user.id,
                    hit_count=2,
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
        "/api/v1/alerts/summary",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["total_alerts"] == 2
    assert data["open_alerts"] == 1
    assert data["unassigned_open_alerts"] == 1
    assert data["total_hit_count"] == 7
    assert data["by_status"] == {"new": 1, "false_positive": 1}
    assert data["by_severity"] == {"high": 1, "low": 1}
    assert data["by_category"] == {"authentication": 1, "network": 1}
