"""Focused tests for User Directory CSV/JSON export endpoint."""

import json

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _admin_headers(client, app):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        user = User(
            email="users-export-admin@cybershield.local",
            username="usersexportadmin",
            full_name="Users Export Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "users-export-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_export_users_csv_and_json_no_password_hash(client, app):
    headers = _admin_headers(client, app)

    csv_resp = client.get("/api/v1/users/export?format=csv", headers=headers)
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    body = csv_resp.get_data(as_text=True)
    assert "users-export-admin@cybershield.local" in body
    assert "password_hash" not in body

    json_resp = client.get("/api/v1/users/export?format=json", headers=headers)
    assert json_resp.status_code == 200
    raw = json_resp.get_data(as_text=True)
    assert "password_hash" not in raw
    payload = json.loads(raw)
    assert payload["count"] >= 1

    bad_resp = client.get("/api/v1/users/export?format=xml", headers=headers)
    assert bad_resp.status_code == 400
