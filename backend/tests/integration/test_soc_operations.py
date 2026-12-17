"""Integration tests for Phase 5 incidents, investigations, cases, SLAs, and notifications."""

from datetime import datetime, timedelta, timezone

from app.extensions import db
from app.models.detection import Alert
from app.models.rbac import Role
from app.models.soc import Notification, SlaTracking
from app.models.user import User
from app.tasks.notification_tasks import deliver_notification_task
from app.utils.security import hash_password

STRONG_PW = "Phase5SocOps!2026#"


def _create_user(email: str, username: str, role_name: str) -> User:
    role = Role.query.filter_by(name=role_name).first()
    user = User(
        email=email,
        username=username,
        full_name=username,
        password_hash=hash_password(STRONG_PW),
        roles=[role],
    )
    db.session.add(user)
    db.session.commit()
    return user


def _auth_headers(client, email: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW})
    return {"Authorization": f"Bearer {res.get_json()['data']['access_token']}"}


def test_incident_lifecycle_dedup_assignment_and_rbac(client, app):
    """Incidents prevent duplicate alert linking, track assignments, and enforce RBAC."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        analyst = _create_user("analyst@cs.local", "analyst1", "security_analyst")
        _create_user("viewer@cs.local", "viewer1", "viewer")
        analyst_id = analyst.id

    eng_h = _auth_headers(client, "eng@cs.local")
    analyst_h = _auth_headers(client, "analyst@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Viewer cannot create incidents
    assert (
        client.post(
            "/api/v1/incidents",
            headers=viewer_h,
            json={"title": "Viewer Forbidden"},
        ).status_code
        == 403
    )

    # Create source & ingest critical event to generate alert
    src = client.post(
        "/api/v1/sources",
        headers=eng_h,
        json={
            "name": "soc-fw",
            "source_type": "network_security",
            "parser_type": "json",
            "allowed_roles": ["admin", "security_engineer", "security_analyst", "viewer"],
        },
    ).get_json()["data"]["source"]

    client.post(
        "/api/v1/logs/ingest",
        headers={"X-Source-Key": src["ingest_key"]},
        json={
            "events": [
                {
                    "timestamp": "2026-12-17T14:00:00Z",
                    "event_category": "network",
                    "event_action": "c2_beacon_blocked",
                    "severity": "critical",
                }
            ]
        },
    )

    with app.app_context():
        alert_id = Alert.query.first().id

    # Create incident from alert
    inc_res = client.post(
        "/api/v1/incidents",
        headers=analyst_h,
        json={
            "title": "Critical Network Beacon Blocked",
            "severity": "critical",
            "priority": "p1",
            "alert_ids": [alert_id],
        },
    )
    assert inc_res.status_code == 201
    inc = inc_res.get_json()["data"]["incident"]
    inc_id = inc["id"]
    assert inc["incident_ref"].startswith("INC-")
    assert inc["linked_alert_ids"] == [alert_id]

    # Duplicate incident creation for same active alert returns 409
    dup_res = client.post(
        "/api/v1/incidents",
        headers=analyst_h,
        json={"title": "Duplicate Attempt", "alert_ids": [alert_id]},
    )
    assert dup_res.status_code == 409
    assert dup_res.get_json()["error"]["code"] == "DUPLICATE_INCIDENT"

    # Assign incident -> generates notification + history
    assign_res = client.patch(
        f"/api/v1/incidents/{inc_id}/assign",
        headers=eng_h,
        json={"assigned_to": analyst_id},
    )
    assert assign_res.status_code == 200

    hist_res = client.get(f"/api/v1/incidents/{inc_id}/history", headers=analyst_h)
    assert hist_res.status_code == 200
    assert len(hist_res.get_json()["data"]["history"]) == 1

    # Status lifecycle & internal note filtering
    assert (
        client.patch(
            f"/api/v1/incidents/{inc_id}/status",
            headers=analyst_h,
            json={"status": "investigating"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/incidents/{inc_id}/notes",
            headers=analyst_h,
            json={"content": "Internal analyst hypothesis", "is_internal": True},
        ).status_code
        == 201
    )

    # Viewer cannot see internal notes on timeline
    viewer_tl = client.get(f"/api/v1/incidents/{inc_id}/timeline", headers=viewer_h)
    assert viewer_tl.status_code == 200
    assert all(not item["is_internal"] for item in viewer_tl.get_json()["data"]["timeline"])


def test_investigation_case_notifications_and_sla_workflows(client, app):
    """Investigations, cases, SLA overdue detection, and notifications work end-to-end."""
    with app.app_context():
        analyst = _create_user("analyst@cs.local", "analyst1", "security_analyst")
        eng = _create_user("eng@cs.local", "eng1", "security_engineer")
        analyst_id, eng_id = analyst.id, eng.id

    analyst_h = _auth_headers(client, "analyst@cs.local")
    eng_h = _auth_headers(client, "eng@cs.local")

    inc_id = client.post(
        "/api/v1/incidents",
        headers=analyst_h,
        json={"title": "Suspicious SSH Activity", "severity": "high", "priority": "p2"},
    ).get_json()["data"]["incident"]["id"]

    # Investigation workspace
    inv_res = client.post(
        "/api/v1/investigations",
        headers=analyst_h,
        json={
            "incident_id": inc_id,
            "title": "SSH Log Correlation",
            "objective": "Verify source IP ownership",
            "hypothesis": "Automated scanner activity",
            "assigned_to": eng_id,
        },
    )
    assert inv_res.status_code == 201
    inv_id = inv_res.get_json()["data"]["investigation"]["id"]

    assert (
        client.post(
            f"/api/v1/investigations/{inv_id}/findings",
            headers=analyst_h,
            json={
                "finding_type": "observed_evidence",
                "title": "5 failed SSH logins",
                "description": "Observed in auth.log",
                "confidence": 95,
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/investigations/{inv_id}/evidence",
            headers=analyst_h,
            json={
                "evidence_type": "security_event",
                "reference_id": "evt-101",
                "summary": "SSH fail",
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/investigations/{inv_id}/notes",
            headers=analyst_h,
            json={"content": "Needs firewall blocklist review", "is_internal": True},
        ).status_code
        == 201
    )

    # Case management
    case_res = client.post(
        "/api/v1/cases",
        headers=analyst_h,
        json={
            "title": "Q4 SSH Brute-Force Case",
            "severity": "high",
            "priority": "p2",
            "owner_id": eng_id,
            "incident_ids": [inc_id],
        },
    )
    assert case_res.status_code == 201
    case_id = case_res.get_json()["data"]["case"]["id"]

    assert (
        client.post(
            f"/api/v1/cases/{case_id}/comments",
            headers=analyst_h,
            json={"content": "Escalated for containment review", "is_internal": True},
        ).status_code
        == 201
    )
    assert (
        client.patch(
            f"/api/v1/cases/{case_id}/status",
            headers=eng_h,
            json={"status": "resolved", "final_summary": "Mitigated"},
        ).status_code
        == 200
    )

    # Notifications: engineer received assignment + note + comment notifications
    notif_res = client.get("/api/v1/notifications", headers=eng_h)
    assert notif_res.status_code == 200
    notifs = notif_res.get_json()["data"]["notifications"]
    assert len(notifs) >= 2

    # Anti-IDOR: analyst cannot mark engineer's notification as read
    assert (
        client.patch(f"/api/v1/notifications/{notifs[0]['id']}/read", headers=analyst_h).status_code
        == 403
    )

    # Engineer marks notification read & updates preferences
    assert (
        client.patch(f"/api/v1/notifications/{notifs[0]['id']}/read", headers=eng_h).status_code
        == 200
    )
    assert client.post("/api/v1/notifications/read-all", headers=eng_h).status_code == 200
    assert (
        client.patch(
            "/api/v1/notifications/preferences",
            headers=eng_h,
            json={"notify_on_comments": False},
        ).status_code
        == 200
    )

    # Celery notification task idempotency (duplicate dedup_key is skipped)
    with app.app_context():
        r1 = deliver_notification_task.run(
            analyst_id, "incident.assigned", "Test", "Body", "dedup-task-1"
        )
        r2 = deliver_notification_task.run(
            analyst_id, "incident.assigned", "Test", "Body", "dedup-task-1"
        )
        assert r1["delivered"] is True
        assert r2["delivered"] is False
        assert (
            Notification.query.filter_by(user_id=analyst_id, dedup_key="dedup-task-1").count() == 1
        )

        # Simulate overdue SLA on incident
        tr = SlaTracking.query.filter_by(resource_type="incident", resource_id=inc_id).first()
        tr.resolution_due_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.session.commit()

    sla_ov = client.get("/api/v1/sla/overview", headers=analyst_h).get_json()["data"]
    assert sla_ov["breached_count"] >= 1
    assert sla_ov["is_elapsed_time_only"] is True
