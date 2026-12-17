"""Integration tests for Phase 6 PR #13 Cross-Source Event Correlation & Enrichment."""

from app.extensions import db
from app.models.correlation import CorrelationGroup
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password

STRONG_PW = "Phase6Correlation!2026#"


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


def test_cross_source_correlation_enrichment_idempotency_and_anti_idor(client, app):
    """Events from 2 sources sharing IP + IOC match correlate into 1 enriched group."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("viewer@cs.local", "viewer1", "viewer")

    eng_h = _auth_headers(client, "eng@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Add IOC matching shared IP
    client.post(
        "/api/v1/threat-intel/iocs",
        headers=eng_h,
        json={"ioc_type": "ip", "value": "198.51.100.200", "severity": "high"},
    )

    # Create 2 restricted sources for security_engineer only
    src1 = client.post(
        "/api/v1/sources",
        headers=eng_h,
        json={
            "name": "vpn-auth",
            "source_type": "authentication",
            "parser_type": "json",
            "allowed_roles": ["security_engineer"],
        },
    ).get_json()["data"]["source"]
    src2 = client.post(
        "/api/v1/sources",
        headers=eng_h,
        json={
            "name": "db-audit",
            "source_type": "application",
            "parser_type": "json",
            "allowed_roles": ["security_engineer"],
        },
    ).get_json()["data"]["source"]

    client.post(
        "/api/v1/logs/ingest",
        headers={"X-Source-Key": src1["ingest_key"]},
        json={
            "events": [
                {
                    "timestamp": "2026-12-17T18:05:00Z",
                    "source_ip": "198.51.100.200",
                    "username": "svc_deploy",
                    "event_category": "authentication",
                    "event_action": "login_success",
                    "severity": "info",
                }
            ]
        },
    )
    client.post(
        "/api/v1/logs/ingest",
        headers={"X-Source-Key": src2["ingest_key"]},
        json={
            "events": [
                {
                    "timestamp": "2026-12-17T18:10:00Z",
                    "source_ip": "198.51.100.200",
                    "username": "svc_deploy",
                    "event_category": "application",
                    "event_action": "schema_export",
                    "severity": "high",
                }
            ]
        },
    )

    # Run IOC matching then cross-source correlation
    client.post("/api/v1/threat-intel/match", headers=eng_h, json={})
    run1 = client.post("/api/v1/correlation/run", headers=eng_h, json={"window_hours": 48})
    assert run1.status_code == 200
    assert run1.get_json()["data"]["groups_created"] >= 2

    # Idempotent re-run updates existing groups instead of creating duplicates
    with app.app_context():
        count_before = CorrelationGroup.query.count()
    run2 = client.post("/api/v1/correlation/run", headers=eng_h, json={"window_hours": 48})
    assert run2.get_json()["data"]["groups_created"] == 0
    with app.app_context():
        assert CorrelationGroup.query.count() == count_before

    groups_res = client.get("/api/v1/correlation/groups", headers=eng_h)
    groups = groups_res.get_json()["data"]["groups"]
    assert groups[0]["ioc_match_count"] >= 2
    assert groups[0]["enriched_risk_score"] > 65.0

    # Detail view includes observed evidence
    detail = client.get(f"/api/v1/correlation/groups/{groups[0]['id']}", headers=eng_h)
    assert detail.status_code == 200
    assert len(detail.get_json()["data"]["evidence"]) >= 2

    # Anti-IDOR: viewer without access to restricted sources gets 403 on detail & empty list
    assert (
        client.get("/api/v1/correlation/groups", headers=viewer_h).get_json()["data"]["groups"]
        == []
    )
    assert (
        client.get(f"/api/v1/correlation/groups/{groups[0]['id']}", headers=viewer_h).status_code
        == 403
    )
