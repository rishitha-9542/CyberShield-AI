"""Integration tests for Phase 4 detection rules, correlation, alerts, risk, and RBAC."""

from app.extensions import db
from app.models.detection import Alert, DetectionResult, RiskAssessment
from app.models.rbac import Role
from app.models.user import User
from app.tasks.detection_tasks import evaluate_batch_detections_task
from app.utils.security import hash_password

STRONG_PW = "Phase4Detection!2026#"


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


def test_detection_rule_crud_validation_and_rbac(client, app):
    """Rule CRUD, validation, enable/disable, and RBAC enforcement work as expected."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("viewer@cs.local", "viewer1", "viewer")

    eng_h = _auth_headers(client, "eng@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Viewer can read rules but cannot create
    assert client.get("/api/v1/rules", headers=viewer_h).status_code == 200
    assert (
        client.post(
            "/api/v1/rules",
            headers=viewer_h,
            json={
                "name": "Unauthorized Rule",
                "category": "network",
                "severity": "low",
                "condition_json": {
                    "logic": "AND",
                    "conditions": [{"field": "severity", "operator": "eq", "value": "low"}],
                },
            },
        ).status_code
        == 403
    )

    # Invalid regex rejected
    bad_regex = client.post(
        "/api/v1/rules",
        headers=eng_h,
        json={
            "name": "Bad Regex Rule",
            "category": "network",
            "severity": "medium",
            "condition_json": {
                "logic": "AND",
                "conditions": [{"field": "raw_event", "operator": "regex", "value": "[unclosed"}],
            },
        },
    )
    assert bad_regex.status_code == 400

    # Create valid OR match rule
    create_res = client.post(
        "/api/v1/rules",
        headers=eng_h,
        json={
            "name": "Suspicious Admin Tooling",
            "description": "Detects privileged command execution",
            "category": "privilege_escalation",
            "severity": "medium",
            "rule_type": "match",
            "condition_json": {
                "logic": "OR",
                "conditions": [
                    {"field": "event_action", "operator": "eq", "value": "privilege_escalation"},
                    {"field": "username", "operator": "eq", "value": "root"},
                ],
            },
        },
    )
    assert create_res.status_code == 201
    rule_id = create_res.get_json()["data"]["rule"]["id"]

    # Disable and delete custom rule
    patch_res = client.patch(f"/api/v1/rules/{rule_id}", headers=eng_h, json={"is_enabled": False})
    assert patch_res.status_code == 200
    assert patch_res.get_json()["data"]["rule"]["is_enabled"] is False

    del_res = client.delete(f"/api/v1/rules/{rule_id}", headers=eng_h)
    assert del_res.status_code == 200
    assert del_res.get_json()["data"]["deleted"] is True


def test_threshold_correlation_dedup_alert_lifecycle_and_risk(client, app):
    """Ingesting brute-force + success triggers threshold, correlation, alerts, and risk."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        analyst = _create_user("analyst@cs.local", "analyst1", "security_analyst")
        analyst_id = analyst.id

    eng_h = _auth_headers(client, "eng@cs.local")
    analyst_h = _auth_headers(client, "analyst@cs.local")

    src = client.post(
        "/api/v1/sources",
        headers=eng_h,
        json={
            "name": "auth-gw-01",
            "source_type": "authentication",
            "parser_type": "json",
            "allowed_roles": ["security_engineer", "security_analyst"],
        },
    ).get_json()["data"]["source"]

    # 5 failed logins + 1 successful login from same IP -> triggers SSH Brute Force & Correlation
    events = [
        {
            "timestamp": f"2026-12-17T10:00:0{i}Z",
            "hostname": "gw-01",
            "source_ip": "198.51.100.77",
            "username": "ops",
            "event_category": "authentication",
            "event_action": "login_failed",
            "severity": "medium",
        }
        for i in range(5)
    ] + [
        {
            "timestamp": "2026-12-17T10:01:00Z",
            "hostname": "gw-01",
            "source_ip": "198.51.100.77",
            "username": "ops",
            "event_category": "authentication",
            "event_action": "login_success",
            "severity": "info",
        }
    ]

    ingest_res = client.post(
        "/api/v1/logs/ingest",
        headers={"X-Source-Key": src["ingest_key"]},
        json={"events": events},
    )
    assert ingest_res.status_code == 202
    batch_id = ingest_res.get_json()["data"]["batch"]["id"]

    # Re-running Celery detection task is idempotent (0 new detections)
    with app.app_context():
        initial_det_count = DetectionResult.query.count()
        assert initial_det_count >= 2
        rerun = evaluate_batch_detections_task.run(batch_id)
        assert rerun["detections"] == 0
        assert DetectionResult.query.count() == initial_det_count

    # Alerts generated with RiskAssessment
    alerts_res = client.get("/api/v1/alerts", headers=analyst_h)
    assert alerts_res.status_code == 200
    alerts = alerts_res.get_json()["data"]["alerts"]
    assert len(alerts) >= 2
    alert_id = alerts[0]["id"]
    assert alerts[0]["risk_score"] is not None
    assert "not proof of compromise" in alerts[0]["risk_explanation"]

    # Alert assignment, status transition, and analyst note
    assign_res = client.patch(
        f"/api/v1/alerts/{alert_id}/assign",
        headers=analyst_h,
        json={"assigned_to": analyst_id},
    )
    assert assign_res.status_code == 200
    assert assign_res.get_json()["data"]["alert"]["assigned_to"] == analyst_id

    status_res = client.patch(
        f"/api/v1/alerts/{alert_id}/status",
        headers=analyst_h,
        json={"status": "resolved", "resolution_notes": "Confirmed authorized pentest."},
    )
    assert status_res.status_code == 200
    assert status_res.get_json()["data"]["alert"]["status"] == "resolved"

    note_res = client.post(
        f"/api/v1/alerts/{alert_id}/notes",
        headers=analyst_h,
        json={"content": "Verified with infrastructure team."},
    )
    assert note_res.status_code == 201

    detail_res = client.get(f"/api/v1/alerts/{alert_id}", headers=analyst_h)
    assert detail_res.status_code == 200
    assert len(detail_res.get_json()["data"]["notes"]) == 1
    assert len(detail_res.get_json()["data"]["history"]) >= 3

    # Monitoring dashboard & risk endpoint
    dash = client.get("/api/v1/monitoring/dashboard", headers=analyst_h).get_json()["data"]
    assert dash["total_events"] == 6
    assert dash["total_alerts"] >= 2
    assert dash["active_rules"] >= 4

    risk_res = client.get("/api/v1/monitoring/risk", headers=analyst_h)
    assert risk_res.status_code == 200
    assert len(risk_res.get_json()["data"]["assessments"]) >= 2


def test_anti_idor_on_alerts_results_and_monitoring(client, app):
    """Unauthorized users cannot view or triage alerts from restricted sources."""
    with app.app_context():
        _create_user("owner@cs.local", "owner1", "security_engineer")
        _create_user("other_analyst@cs.local", "other_a", "security_analyst")
        _create_user("admin@cs.local", "admin1", "admin")

    owner_h = _auth_headers(client, "owner@cs.local")
    other_h = _auth_headers(client, "other_analyst@cs.local")
    admin_h = _auth_headers(client, "admin@cs.local")

    src = client.post(
        "/api/v1/sources",
        headers=owner_h,
        json={
            "name": "admin-only-fw",
            "source_type": "network_security",
            "parser_type": "json",
            "allowed_roles": ["admin"],
        },
    ).get_json()["data"]["source"]

    client.post(
        "/api/v1/logs/ingest",
        headers={"X-Source-Key": src["ingest_key"]},
        json={
            "events": [
                {
                    "timestamp": "2026-12-17T12:00:00Z",
                    "event_category": "network",
                    "event_action": "intrusion_blocked",
                    "severity": "critical",
                }
            ]
        },
    )

    with app.app_context():
        alert_id = Alert.query.first().id
        assert RiskAssessment.query.filter_by(alert_id=alert_id).first() is not None

    # Restricted analyst sees empty lists and receives 403 on direct alert access
    assert client.get("/api/v1/alerts", headers=other_h).get_json()["data"]["alerts"] == []
    assert client.get(f"/api/v1/alerts/{alert_id}", headers=other_h).status_code == 403
    assert (
        client.patch(
            f"/api/v1/alerts/{alert_id}/status",
            headers=other_h,
            json={"status": "acknowledged"},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/rules/results", headers=other_h).get_json()["data"]["results"] == []
    assert (
        client.get("/api/v1/monitoring/risk", headers=other_h).get_json()["data"]["assessments"]
        == []
    )

    # Admin sees the alert
    assert client.get(f"/api/v1/alerts/{alert_id}", headers=admin_h).status_code == 200
