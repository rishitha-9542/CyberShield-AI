"""Focused tests for Threat Intelligence Summary & Coverage endpoint."""

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _admin_headers(client, app):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        user = User(
            email="ti-sum-admin@cybershield.local",
            username="tisumadmin",
            full_name="TI Summary Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "ti-sum-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_threat_intel_summary_counts(client, app):
    unauth = client.get("/api/v1/threat-intel/summary")
    assert unauth.status_code == 401

    headers = _admin_headers(client, app)
    create_resp = client.post(
        "/api/v1/threat-intel/iocs",
        headers=headers,
        json={
            "ioc_type": "ip",
            "value": "198.51.100.77",
            "confidence": 92,
            "severity": "high",
            "source_name": "manual_ti",
        },
    )
    assert create_resp.status_code == 201

    resp = client.get("/api/v1/threat-intel/summary", headers=headers)
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["active_iocs"] >= 1
    assert data["by_type"]["ip"] >= 1
    assert data["by_severity"]["high"] >= 1
    assert "total_matches" in data
