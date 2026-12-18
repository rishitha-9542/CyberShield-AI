"""Focused tests for Security Audit Log Summary & Analytics endpoint."""

from app.extensions import db
from app.models.audit import AuditLog
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _admin_headers(client, app):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        user = User(
            email="audit-sum-admin@cybershield.local",
            username="auditsumadmin",
            full_name="Audit Summary Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "audit-sum-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_audit_summary_analytics_and_validation(client, app):
    unauth = client.get("/api/v1/audit/summary")
    assert unauth.status_code == 401

    headers = _admin_headers(client, app)
    with app.app_context():
        db.session.add_all(
            [
                AuditLog(
                    actor_email="intruder@example.com",
                    event_type="auth.login.failed",
                    outcome="failure",
                    resource_type="user",
                ),
                AuditLog(
                    actor_email="audit-sum-admin@cybershield.local",
                    event_type="rules.created",
                    outcome="success",
                    resource_type="detection_rule",
                ),
            ]
        )
        db.session.commit()

    resp = client.get("/api/v1/audit/summary?hours=24", headers=headers)
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["window_hours"] == 24
    assert data["total_events"] >= 2
    assert data["failure_events"] >= 1
    assert len(data["top_event_types"]) >= 1
    assert len(data["top_actors"]) >= 1

    bad_resp = client.get("/api/v1/audit/summary?hours=9999", headers=headers)
    assert bad_resp.status_code == 400
