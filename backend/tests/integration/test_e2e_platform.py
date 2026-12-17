"""End-to-end cross-phase platform verification test (Phases 1-8)."""

from datetime import datetime, timezone

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password

STRONG_PW = "Phase8E2EPlatform!2026#"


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


def test_full_platform_end_to_end_lifecycle(client, app):
    """Verify Auth -> Ingestion -> Vuln/Remediation -> Compliance -> Report -> Ready."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("analyst@cs.local", "analyst1", "security_analyst")

    eng_h = _auth_headers(client, "eng@cs.local")
    analyst_h = _auth_headers(client, "analyst@cs.local")

    # 1. Create log source
    src_res = client.post(
        "/api/v1/sources",
        headers=eng_h,
        json={
            "name": "E2E Auth Gateway",
            "source_type": "authentication",
            "parser_type": "json",
            "allowed_roles": ["security_engineer", "security_analyst"],
        },
    )
    assert src_res.status_code == 201
    source_id = src_res.get_json()["data"]["source"]["id"]

    # 2. Ingest failed login event
    ingest_res = client.post(
        "/api/v1/logs/ingest",
        headers=eng_h,
        json={
            "source_id": source_id,
            "events": [
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "hostname": "auth-gw-01",
                    "source_ip": "198.51.100.77",
                    "username": "svc_deploy",
                    "event_category": "authentication",
                    "event_action": "login_failed",
                    "severity": "high",
                }
            ],
        },
    )
    assert ingest_res.status_code in (200, 201, 202)

    # 3. Create vulnerability & verify remediation workflow
    vuln_res = client.post(
        "/api/v1/vulnerabilities",
        headers=eng_h,
        json={
            "cve_id": "CVE-2025-8888",
            "title": "Gateway Auth Bypass",
            "cvss_score": 8.8,
            "source_id": source_id,
            "assets": [{"asset_identifier": "auth-gw-01", "criticality": "critical"}],
        },
    )
    assert vuln_res.status_code == 201
    vuln_id = vuln_res.get_json()["data"]["id"]

    task_res = client.post(
        "/api/v1/remediation/tasks",
        headers=analyst_h,
        json={
            "title": "Patch auth-gw-01",
            "vulnerability_id": vuln_id,
            "asset_identifier": "auth-gw-01",
            "source_id": source_id,
            "priority": "critical",
        },
    )
    assert task_res.status_code == 201
    task_id = task_res.get_json()["data"]["id"]

    verify_res = client.post(
        f"/api/v1/remediation/tasks/{task_id}/verify",
        headers=eng_h,
        json={"verification_evidence": "Confirmed patched build 2.4.1 deployed on auth-gw-01"},
    )
    assert verify_res.status_code == 200
    assert verify_res.get_json()["data"]["status"] == "verified_closed"

    # 4. Compliance & Enterprise Report
    fw_res = client.get("/api/v1/compliance/frameworks", headers=analyst_h)
    assert fw_res.status_code == 200
    assert len(fw_res.get_json()["data"]["items"]) >= 3

    rep_res = client.post(
        "/api/v1/reports/generate",
        headers=analyst_h,
        json={"title": "E2E Release Posture", "report_type": "security_posture"},
    )
    assert rep_res.status_code == 201
    rep_id = rep_res.get_json()["data"]["id"]
    assert (
        client.get(f"/api/v1/reports/{rep_id}/export?format=csv", headers=analyst_h).status_code
        == 200
    )

    # 5. Observability readiness & metrics
    ready_res = client.get("/api/v1/observability/ready")
    assert ready_res.status_code == 200
    assert "X-Request-ID" in ready_res.headers
    metrics_res = client.get("/api/v1/observability/metrics", headers=eng_h)
    assert metrics_res.status_code == 200
    assert metrics_res.get_json()["data"]["ingestion"]["total_events"] >= 1
