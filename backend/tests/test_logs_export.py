"""Focused tests for normalized security event CSV/JSON export."""

import json

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _admin_headers(client, app):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        assert admin_role is not None
        user = User(
            email="export-admin@cybershield.local",
            username="exportadmin",
            full_name="Export Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "export-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert login_resp.status_code == 200
    token = login_resp.get_json()["data"]["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_export_events_csv_and_json_and_formula_safety(client, app):
    headers = _admin_headers(client, app)
    src_resp = client.post(
        "/api/v1/sources",
        headers=headers,
        json={"name": "export-src", "source_type": "application", "parser_type": "json"},
    )
    assert src_resp.status_code == 201
    source_id = src_resp.get_json()["data"]["source"]["id"]

    ingest_resp = client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={
            "source_id": source_id,
            "events": [
                {
                    "timestamp": "2026-12-18T10:00:00Z",
                    "hostname": "=cmd|' /C calc'!A0",
                    "username": "alice",
                    "event_category": "auth",
                    "event_action": "login_failed",
                    "severity": "high",
                }
            ],
        },
    )
    assert ingest_resp.status_code == 202

    csv_resp = client.get("/api/v1/logs/export?format=csv", headers=headers)
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    body = csv_resp.get_data(as_text=True)
    assert "'=cmd|" in body
    assert "login_failed" in body

    json_resp = client.get("/api/v1/logs/export?format=json", headers=headers)
    assert json_resp.status_code == 200
    payload = json.loads(json_resp.get_data(as_text=True))
    assert payload["count"] >= 1
    assert any(ev["username"] == "alice" for ev in payload["events"])

    bad_resp = client.get("/api/v1/logs/export?format=xml", headers=headers)
    assert bad_resp.status_code == 400
