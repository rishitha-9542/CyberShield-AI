"""Focused tests for Vulnerability CSV/JSON export endpoint."""

import json

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _admin_headers(client, app):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        user = User(
            email="vuln-export-admin@cybershield.local",
            username="vulnexportadmin",
            full_name="Vuln Export Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "vuln-export-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_export_vulnerabilities_csv_and_json(client, app):
    headers = _admin_headers(client, app)
    create_resp = client.post(
        "/api/v1/vulnerabilities",
        headers=headers,
        json={
            "cve_id": "CVE-2026-1001",
            "title": "=cmd|' /C calc'!A0 OpenSSL issue",
            "description": "Test vulnerability record",
            "cvss_score": 7.5,
            "severity": "high",
            "source_name": "manual_audit",
        },
    )
    assert create_resp.status_code == 201

    csv_resp = client.get("/api/v1/vulnerabilities/export?format=csv", headers=headers)
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    body = csv_resp.get_data(as_text=True)
    assert "CVE-2026-1001" in body
    assert "'=cmd|" in body

    json_resp = client.get("/api/v1/vulnerabilities/export?format=json", headers=headers)
    assert json_resp.status_code == 200
    payload = json.loads(json_resp.get_data(as_text=True))
    assert payload["count"] >= 1

    bad_resp = client.get("/api/v1/vulnerabilities/export?format=xml", headers=headers)
    assert bad_resp.status_code == 400
