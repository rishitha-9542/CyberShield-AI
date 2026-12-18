"""Focused tests for Correlation Groups CSV/JSON export endpoint."""

import json

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _admin_headers(client, app):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        user = User(
            email="corr-export-admin@cybershield.local",
            username="correxportadmin",
            full_name="Correlation Export Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "corr-export-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_export_correlation_groups_csv_and_json(client, app):
    headers = _admin_headers(client, app)

    csv_resp = client.get("/api/v1/correlation/groups/export?format=csv", headers=headers)
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    assert "enriched_risk_score" in csv_resp.get_data(as_text=True)

    json_resp = client.get("/api/v1/correlation/groups/export?format=json", headers=headers)
    assert json_resp.status_code == 200
    payload = json.loads(json_resp.get_data(as_text=True))
    assert "groups" in payload

    bad_resp = client.get("/api/v1/correlation/groups/export?format=xml", headers=headers)
    assert bad_resp.status_code == 400
