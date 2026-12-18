"""Focused tests for Notifications CSV/JSON export endpoint."""

import json

from app.extensions import db
from app.models.rbac import Role
from app.models.soc import Notification
from app.models.user import User
from app.utils.security import hash_password


def _create_user_headers(client, app, email: str, username: str):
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
        user_id = user.id
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return user_id, {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_export_notifications_auth_empty_and_scoped_csv_json(client, app):
    unauth_resp = client.get("/api/v1/notifications/export?format=csv")
    assert unauth_resp.status_code == 401

    user_a_id, headers_a = _create_user_headers(
        client, app, "notif-a@cybershield.local", "notifa"
    )
    user_b_id, _ = _create_user_headers(
        client, app, "notif-b@cybershield.local", "notifb"
    )

    empty_json = client.get("/api/v1/notifications/export?format=json", headers=headers_a)
    assert empty_json.status_code == 200
    assert json.loads(empty_json.get_data(as_text=True))["count"] == 0

    with app.app_context():
        db.session.add_all(
            [
                Notification(
                    user_id=user_a_id,
                    event_type="incident.assigned",
                    title="=cmd|' /C calc'!A0 Assigned",
                    message="Investigate host",
                    dedup_key="notif-a-1",
                    is_read=False,
                ),
                Notification(
                    user_id=user_a_id,
                    event_type="incident.updated",
                    title="Already read item",
                    message="Old update",
                    dedup_key="notif-a-2",
                    is_read=True,
                ),
                Notification(
                    user_id=user_b_id,
                    event_type="incident.assigned",
                    title="Secret user B notification",
                    message="Do not leak",
                    dedup_key="notif-b-1",
                    is_read=False,
                ),
            ]
        )
        db.session.commit()

    csv_resp = client.get("/api/v1/notifications/export?format=csv", headers=headers_a)
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    body = csv_resp.get_data(as_text=True)
    assert "'=cmd|" in body
    assert "Secret user B notification" not in body

    unread_json = client.get(
        "/api/v1/notifications/export?format=json&unread_only=true", headers=headers_a
    )
    assert unread_json.status_code == 200
    payload = json.loads(unread_json.get_data(as_text=True))
    assert payload["count"] == 1
    assert payload["notifications"][0]["is_read"] is False

    bad_resp = client.get("/api/v1/notifications/export?format=xml", headers=headers_a)
    assert bad_resp.status_code == 400
