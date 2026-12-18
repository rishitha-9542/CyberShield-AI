"""Focused tests for Background Task Runs CSV/JSON export endpoint."""

import json

from app.extensions import db
from app.models.background import BackgroundTaskRun
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password


def _admin_headers(client, app):
    with app.app_context():
        admin_role = Role.query.filter(Role.name.ilike("admin")).first()
        user = User(
            email="obs-export-admin@cybershield.local",
            username="obsexportadmin",
            full_name="Obs Export Admin",
            password_hash=hash_password("StrongPass123!"),
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "obs-export-admin@cybershield.local", "password": "StrongPass123!"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.get_json()['data']['access_token']}"}


def test_export_background_tasks_csv_and_json(client, app):
    unauth = client.get("/api/v1/observability/tasks/export?format=csv")
    assert unauth.status_code == 401

    headers = _admin_headers(client, app)
    with app.app_context():
        db.session.add(
            BackgroundTaskRun(
                task_name="app.tasks.threat_intel_tasks.sync_feed",
                celery_task_id="celery-123",
                status="completed",
                attempts=1,
            )
        )
        db.session.commit()

    csv_resp = client.get("/api/v1/observability/tasks/export?format=csv", headers=headers)
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    assert "celery-123" in csv_resp.get_data(as_text=True)

    json_resp = client.get("/api/v1/observability/tasks/export?format=json", headers=headers)
    assert json_resp.status_code == 200
    payload = json.loads(json_resp.get_data(as_text=True))
    assert payload["count"] >= 1

    bad_resp = client.get("/api/v1/observability/tasks/export?format=xml", headers=headers)
    assert bad_resp.status_code == 400
