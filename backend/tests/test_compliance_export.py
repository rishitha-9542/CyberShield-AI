"""Focused tests for Compliance Framework controls CSV/JSON export endpoint."""

import json

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _admin_headers(client, app):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        user = User(
            email="comp-export-admin@cybershield.local",
            username="compexportadmin",
            full_name="Compliance Export Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "comp-export-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_export_compliance_controls_csv_and_json(client, app):
    headers = _admin_headers(client, app)
    fw_resp = client.get("/api/v1/compliance/frameworks", headers=headers)
    assert fw_resp.status_code == 200
    fw_id = fw_resp.get_json()["data"]["items"][0]["framework_id"]

    csv_resp = client.get(
        f"/api/v1/compliance/frameworks/{fw_id}/export?format=csv", headers=headers
    )
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    assert "control_code" in csv_resp.get_data(as_text=True)

    json_resp = client.get(
        f"/api/v1/compliance/frameworks/{fw_id}/export?format=json", headers=headers
    )
    assert json_resp.status_code == 200
    payload = json.loads(json_resp.get_data(as_text=True))
    assert "controls" in payload

    bad_resp = client.get(
        f"/api/v1/compliance/frameworks/{fw_id}/export?format=xml", headers=headers
    )
    assert bad_resp.status_code == 400
