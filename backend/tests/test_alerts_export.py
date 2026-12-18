"""Focused tests for Security Alerts CSV/JSON export endpoint."""

import json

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
            email="alert-export-admin@cybershield.local",
            username="alertexportadmin",
            full_name="Alert Export Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "alert-export-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_export_alerts_csv_and_json(client, app):
    headers = _admin_headers(client, app)
    with app.app_context():
        src = LogSource(
            name="alert-export-src",
            source_type="application",
            parser_type="json",
            ingest_key_hash="alert-export-hash-123",
            is_active=True,
        )
        db.session.add(src)
        db.session.flush()
        a1 = Alert(
            source_id=src.id,
            title="=cmd|' /C calc'!A0 Brute Force",
            description="Repeated auth failures",
            category="auth",
            severity="high",
            status="new",
            fingerprint="export-a1",
        )
        db.session.add(a1)
        db.session.commit()

    csv_resp = client.get("/api/v1/alerts/export?format=csv", headers=headers)
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    assert "'=cmd|" in csv_resp.get_data(as_text=True)

    json_resp = client.get("/api/v1/alerts/export?format=json", headers=headers)
    assert json_resp.status_code == 200
    payload = json.loads(json_resp.get_data(as_text=True))
    assert payload["count"] >= 1

    bad_resp = client.get("/api/v1/alerts/export?format=xml", headers=headers)
    assert bad_resp.status_code == 400
