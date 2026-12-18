"""Tests for GET /api/v1/sources/summary."""

from datetime import datetime, timedelta, timezone

from app.extensions import db
from app.models.logs import LogSource
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import create_jwt_token


def test_sources_summary_requires_auth_and_aggregates(app, client):
    """Ensure sources summary enforces auth, validates stale_hours, and aggregates health."""
    unauth = client.get("/api/v1/sources/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="src-summary@cybershield.local",
            username="src_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        now = datetime.now(timezone.utc)
        db.session.add_all(
            [
                LogSource(
                    name="healthy-linux-auth",
                    source_type="linux_auth",
                    owner_id=user.id,
                    is_active=True,
                    connection_status="connected",
                    last_seen_at=now - timedelta(hours=1),
                ),
                LogSource(
                    name="stale-syslog",
                    source_type="syslog",
                    owner_id=user.id,
                    is_active=True,
                    connection_status="degraded",
                    last_seen_at=now - timedelta(hours=48),
                ),
                LogSource(
                    name="inactive-win",
                    source_type="windows_event",
                    owner_id=user.id,
                    is_active=False,
                    connection_status="pending",
                    last_seen_at=None,
                ),
            ]
        )
        db.session.commit()
        token, _, _ = create_jwt_token(
            user_id=user.id,
            token_type="access",
            expires_delta=timedelta(minutes=15),
        )

    bad = client.get(
        "/api/v1/sources/summary?stale_hours=0",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert bad.status_code == 400

    resp = client.get(
        "/api/v1/sources/summary?stale_hours=24",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["total_sources"] == 3
    assert data["active_sources"] == 2
    assert data["inactive_sources"] == 1
    assert data["stale_sources"] == 1
    assert data["never_seen_sources"] == 1
    assert data["by_source_type"] == {"linux_auth": 1, "syslog": 1, "windows_event": 1}
    assert data["by_connection_status"] == {"connected": 1, "degraded": 1, "pending": 1}
