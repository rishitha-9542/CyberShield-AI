"""Focused tests for Asset Risk Profiles CSV/JSON export endpoint."""

import json

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _admin_headers(client, app):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        user = User(
            email="asset-export-admin@cybershield.local",
            username="assetexportadmin",
            full_name="Asset Export Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "asset-export-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_export_asset_risk_csv_and_json(client, app):
    headers = _admin_headers(client, app)
    calc_resp = client.post(
        "/api/v1/asset-risk/calculate",
        headers=headers,
        json={"asset_identifier": "db-prod-01", "criticality": "high", "asset_type": "database"},
    )
    assert calc_resp.status_code == 200

    csv_resp = client.get("/api/v1/asset-risk/export?format=csv", headers=headers)
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    assert "db-prod-01" in csv_resp.get_data(as_text=True)

    json_resp = client.get("/api/v1/asset-risk/export?format=json", headers=headers)
    assert json_resp.status_code == 200
    payload = json.loads(json_resp.get_data(as_text=True))
    assert payload["count"] >= 1

    bad_resp = client.get("/api/v1/asset-risk/export?format=xml", headers=headers)
    assert bad_resp.status_code == 400
