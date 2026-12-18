"""Focused tests for AI Assistant Session CSV/JSON export endpoint."""

import json

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _user_headers(client, app, email: str, username: str):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        user = User(
            email=email,
            username=username,
            full_name=username,
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": "StrongPass123!"})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_export_ai_session_csv_json_and_ownership(client, app):
    headers_a = _user_headers(client, app, "ai-exp-a@cybershield.local", "aiexpa")
    headers_b = _user_headers(client, app, "ai-exp-b@cybershield.local", "aiexpb")

    sess_resp = client.post(
        "/api/v1/ai/sessions", headers=headers_a, json={"title": "Auth Investigation"}
    )
    assert sess_resp.status_code == 201
    session_id = sess_resp.get_json()["data"]["session"]["id"]

    csv_resp = client.get(f"/api/v1/ai/sessions/{session_id}/export?format=csv", headers=headers_a)
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    assert "provider_name" in csv_resp.get_data(as_text=True)

    json_resp = client.get(
        f"/api/v1/ai/sessions/{session_id}/export?format=json", headers=headers_a
    )
    assert json_resp.status_code == 200
    payload = json.loads(json_resp.get_data(as_text=True))
    assert payload["session"]["id"] == session_id

    forbidden_resp = client.get(
        f"/api/v1/ai/sessions/{session_id}/export?format=csv", headers=headers_b
    )
    assert forbidden_resp.status_code == 403

    bad_resp = client.get(f"/api/v1/ai/sessions/{session_id}/export?format=xml", headers=headers_a)
    assert bad_resp.status_code == 400
