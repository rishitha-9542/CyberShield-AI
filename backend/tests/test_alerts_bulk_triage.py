"""Focused tests for bulk alert triage endpoint."""

from app.extensions import db
from app.models.detection import Alert
from app.models.logs import LogSource
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _admin_headers(client, app):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        user = User(
            email="bulk-alert-admin@cybershield.local",
            username="bulkalertadmin",
            full_name="Bulk Alert Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "bulk-alert-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_bulk_alert_status_transition(client, app):
    headers = _admin_headers(client, app)
    with app.app_context():
        src = LogSource(
            name="bulk-alert-src",
            source_type="application",
            parser_type="json",
            ingest_key_hash="bulk-alert-hash-1234",
            is_active=True,
        )
        db.session.add(src)
        db.session.flush()
        a1 = Alert(
            source_id=src.id,
            title="Repeated SSH failures",
            description="Multiple failed logins",
            category="auth",
            severity="high",
            status="new",
            fingerprint="bulk-a1",
        )
        a2 = Alert(
            source_id=src.id,
            title="Suspicious sudo",
            description="Unexpected sudo attempt",
            category="auth",
            severity="medium",
            status="new",
            fingerprint="bulk-a2",
        )
        db.session.add_all([a1, a2])
        db.session.commit()
        ids = [a1.id, a2.id, 99999]

    resp = client.post(
        "/api/v1/alerts/bulk-status",
        headers=headers,
        json={"alert_ids": ids, "status": "acknowledged", "resolution_notes": "Batch triaged"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["updated_count"] == 2
    assert len(data["skipped"]) == 1
    assert data["skipped"][0]["reason"] == "not_found"

    bad_resp = client.post(
        "/api/v1/alerts/bulk-status",
        headers=headers,
        json={"alert_ids": [], "status": "acknowledged"},
    )
    assert bad_resp.status_code == 400
