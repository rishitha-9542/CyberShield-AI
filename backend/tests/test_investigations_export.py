"""Focused tests for Investigations CSV/JSON export endpoint."""

import json

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _admin_headers(client, app):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        user = User(
            email="inv-export-admin@cybershield.local",
            username="invexportadmin",
            full_name="Investigation Export Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "inv-export-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_export_investigations_csv_and_json(client, app):
    headers = _admin_headers(client, app)
    inc_resp = client.post(
        "/api/v1/incidents",
        headers=headers,
        json={
            "title": "Suspicious Auth Incident",
            "description": "Investigate login spike",
            "category": "credential_compromise",
            "severity": "high",
            "priority": "p2",
        },
    )
    assert inc_resp.status_code == 201
    incident_id = inc_resp.get_json()["data"]["incident"]["id"]

    inv_resp = client.post(
        "/api/v1/investigations",
        headers=headers,
        json={
            "incident_id": incident_id,
            "title": "=cmd|' /C calc'!A0 Auth Investigation",
            "objective": "Scope affected accounts",
        },
    )
    assert inv_resp.status_code == 201

    csv_resp = client.get("/api/v1/investigations/export?format=csv", headers=headers)
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    assert "'=cmd|" in csv_resp.get_data(as_text=True)

    json_resp = client.get("/api/v1/investigations/export?format=json", headers=headers)
    assert json_resp.status_code == 200
    payload = json.loads(json_resp.get_data(as_text=True))
    assert payload["count"] >= 1

    bad_resp = client.get("/api/v1/investigations/export?format=xml", headers=headers)
    assert bad_resp.status_code == 400
