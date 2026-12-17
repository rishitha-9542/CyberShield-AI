"""Integration tests for Phase 7 PR #17 Remediation & Asset Risk Management."""

from datetime import datetime, timedelta, timezone

from app.extensions import db
from app.models.logs import IngestionBatch, LogSource, SecurityEvent
from app.models.rbac import Role
from app.models.threat_intel import ThreatIndicator, ThreatIndicatorMatch
from app.models.user import User
from app.utils.security import hash_password, hash_token

STRONG_PW = "Phase7Remediation!2026#"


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


def test_remediation_workflow_verification_and_overdue_tracking(client, app):
    """Test remediation task lifecycle, mandatory verification evidence, and overdue filter."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("analyst@cs.local", "analyst1", "security_analyst")
        _create_user("viewer@cs.local", "viewer1", "viewer")

    eng_h = _auth_headers(client, "eng@cs.local")
    analyst_h = _auth_headers(client, "analyst@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Create vulnerability first
    vuln_res = client.post(
        "/api/v1/vulnerabilities",
        headers=eng_h,
        json={
            "cve_id": "CVE-2025-5555",
            "title": "TLS Weak Cipher",
            "cvss_score": 7.2,
            "assets": [{"asset_identifier": "web-prod-01", "criticality": "critical"}],
        },
    )
    assert vuln_res.status_code == 201
    vuln_id = vuln_res.get_json()["data"]["id"]

    # Create overdue remediation task
    past_due = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    task_res = client.post(
        "/api/v1/remediation/tasks",
        headers=analyst_h,
        json={
            "title": "Disable weak TLS ciphers on web-prod-01",
            "vulnerability_id": vuln_id,
            "asset_identifier": "web-prod-01",
            "priority": "high",
            "due_date": past_due,
        },
    )
    assert task_res.status_code == 201
    task_id = task_res.get_json()["data"]["id"]
    assert task_res.get_json()["data"]["is_overdue"] is True

    # Overdue filter returns task
    overdue_list = client.get("/api/v1/remediation/tasks?overdue=true", headers=viewer_h)
    assert overdue_list.status_code == 200
    assert overdue_list.get_json()["data"]["total"] == 1

    # Cannot directly PATCH status to verified_closed without /verify
    bad_close = client.patch(
        f"/api/v1/remediation/tasks/{task_id}",
        headers=eng_h,
        json={"status": "verified_closed"},
    )
    assert bad_close.status_code == 400

    # Analyst cannot verify/approve closure
    assert (
        client.post(
            f"/api/v1/remediation/tasks/{task_id}/verify",
            headers=analyst_h,
            json={"verification_evidence": "Verified TLS 1.3 only via openssl s_client"},
        ).status_code
        == 403
    )

    # Engineer verifies with short evidence -> 400
    assert (
        client.post(
            f"/api/v1/remediation/tasks/{task_id}/verify",
            headers=eng_h,
            json={"verification_evidence": "ok"},
        ).status_code
        == 400
    )

    # Engineer verifies with proper evidence -> verified_closed & asset verified_fixed
    verify_res = client.post(
        f"/api/v1/remediation/tasks/{task_id}/verify",
        headers=eng_h,
        json={"verification_evidence": "Verified TLS 1.3 only via openssl s_client output"},
    )
    assert verify_res.status_code == 200
    assert verify_res.get_json()["data"]["status"] == "verified_closed"

    vuln_detail = client.get(f"/api/v1/vulnerabilities/{vuln_id}", headers=eng_h).get_json()["data"]
    assert vuln_detail["assets"][0]["status"] == "verified_fixed"


def test_risk_acceptance_asset_risk_profile_and_anti_idor(client, app):
    """Test risk acceptance SoD/expiry, asset risk calculation, and source anti-IDOR."""
    with app.app_context():
        admin = _create_user("admin@cs.local", "admin1", "admin")
        _create_user("analyst2@cs.local", "analyst2", "security_analyst")
        _create_user("eng2@cs.local", "eng2", "security_engineer")

        restricted_src = LogSource(
            name="Restricted Core DB",
            source_type="linux_system",
            parser_type="json",
            owner_id=admin.id,
            allowed_roles=["admin"],
            is_active=True,
        )
        db.session.add(restricted_src)
        db.session.flush()
        restricted_src_id = restricted_src.id

        ind = ThreatIndicator(
            ioc_type="ip",
            value="db-core-01",
            value_hash=hash_token("db-core-01"),
            confidence=85,
            severity="high",
            is_active=True,
        )
        db.session.add(ind)
        db.session.flush()
        batch = IngestionBatch(source_id=restricted_src_id, ingest_mode="rest", status="completed")
        db.session.add(batch)
        db.session.flush()
        ev = SecurityEvent(
            batch_id=batch.id,
            source_id=restricted_src_id,
            event_hash=hash_token("db-core-01-evt"),
            event_timestamp=datetime.now(timezone.utc),
            hostname="db-core-01",
            event_category="network",
            event_action="connect",
            severity="high",
            parser_name="json",
            parser_version="1.0",
            raw_event="{}",
        )
        db.session.add(ev)
        db.session.flush()
        db.session.add(
            ThreatIndicatorMatch(
                indicator_id=ind.id,
                event_id=ev.id,
                source_id=restricted_src_id,
                matched_field="hostname",
                matched_value="db-core-01",
            )
        )
        db.session.commit()

    admin_h = _auth_headers(client, "admin@cs.local")
    analyst_h = _auth_headers(client, "analyst2@cs.local")
    eng_h = _auth_headers(client, "eng2@cs.local")

    # Request risk acceptance with past expiry -> 400
    bad_ra = client.post(
        "/api/v1/remediation/risk-acceptances",
        headers=analyst_h,
        json={
            "asset_identifier": "app-01",
            "justification": "Legacy dependency scheduled for Q3 migration",
            "expires_at": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
        },
    )
    assert bad_ra.status_code == 400

    # Valid risk acceptance request
    future_exp = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    ra_res = client.post(
        "/api/v1/remediation/risk-acceptances",
        headers=analyst_h,
        json={
            "asset_identifier": "app-01",
            "justification": "Legacy dependency scheduled for Q3 migration",
            "compensating_controls": "Isolated VLAN + WAF virtual patching",
            "expires_at": future_exp,
        },
    )
    assert ra_res.status_code == 201
    ra_id = ra_res.get_json()["data"]["id"]

    # Analyst cannot approve
    assert (
        client.patch(
            f"/api/v1/remediation/risk-acceptances/{ra_id}/review",
            headers=analyst_h,
            json={"decision": "approved"},
        ).status_code
        == 403
    )

    # Engineer approves
    approved_ra = client.patch(
        f"/api/v1/remediation/risk-acceptances/{ra_id}/review",
        headers=eng_h,
        json={"decision": "approved"},
    )
    assert approved_ra.status_code == 200
    assert approved_ra.get_json()["data"]["status"] == "approved"
    assert (
        len(
            client.get("/api/v1/remediation/risk-acceptances", headers=eng_h).get_json()["data"][
                "items"
            ]
        )
        == 1
    )

    # Admin calculates risk profile on restricted asset
    calc_res = client.post(
        "/api/v1/asset-risk/calculate",
        headers=admin_h,
        json={
            "asset_identifier": "db-core-01",
            "criticality": "critical",
            "source_id": restricted_src_id,
        },
    )
    assert calc_res.status_code == 200
    risk_data = calc_res.get_json()["data"]
    assert risk_data["ti_match_count"] == 1
    assert risk_data["risk_score"] > 0
    assert len(risk_data["risk_trend"]) == 1

    # Analyst cannot see restricted asset risk profile (anti-IDOR)
    analyst_profiles = client.get("/api/v1/asset-risk", headers=analyst_h).get_json()["data"][
        "items"
    ]
    assert all(p["asset_identifier"] != "db-core-01" for p in analyst_profiles)
