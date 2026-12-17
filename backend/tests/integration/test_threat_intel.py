"""Integration tests for Phase 6 PR #12 Threat Intelligence & IOC Management."""

import json

from app.extensions import db
from app.models.rbac import Role
from app.models.threat_intel import ThreatIndicator
from app.models.user import User
from app.tasks.threat_intel_tasks import match_iocs_task
from app.utils.security import hash_password

STRONG_PW = "Phase6ThreatIntel!2026#"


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


def test_feed_ssrf_validation_stix2_sync_and_matching(client, app):
    """Feed URLs block SSRF, STIX2 sync normalizes IOCs, and matching flags events."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("viewer@cs.local", "viewer1", "viewer")

    eng_h = _auth_headers(client, "eng@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Viewer cannot create feeds or IOCs
    assert (
        client.post(
            "/api/v1/threat-intel/feeds",
            headers=viewer_h,
            json={"name": "v-feed", "feed_format": "stix2"},
        ).status_code
        == 403
    )

    # SSRF internal IP blocked
    ssrf_res = client.post(
        "/api/v1/threat-intel/feeds",
        headers=eng_h,
        json={
            "name": "ssrf-feed",
            "feed_format": "stix2",
            "feed_url": "http://169.254.169.254/latest/meta-data/",
        },
    )
    assert ssrf_res.status_code == 400

    # Valid feed with encrypted API key (never exposed)
    feed_res = client.post(
        "/api/v1/threat-intel/feeds",
        headers=eng_h,
        json={
            "name": "AlienVault-STIX",
            "feed_format": "stix2",
            "feed_url": "https://feeds.example.org/stix2",
            "api_key": "super-secret-feed-key",
        },
    )
    assert feed_res.status_code == 201
    feed = feed_res.get_json()["data"]["feed"]
    assert feed["has_api_key"] is True
    assert "super-secret-feed-key" not in json.dumps(feed)

    # Sync STIX 2.x bundle
    stix_bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "indicator",
                "pattern": "[ipv4-addr:value = '203.0.113.88']",
                "confidence": 90,
                "labels": ["scanner"],
            },
            {
                "type": "indicator",
                "pattern": "[domain-name:value = 'BAD-C2.EXAMPLE.COM']",
                "confidence": 85,
                "labels": ["c2"],
            },
        ],
    }
    sync_res = client.post(
        f"/api/v1/threat-intel/feeds/{feed['id']}/sync",
        headers=eng_h,
        json={"raw_content": json.dumps(stix_bundle)},
    )
    assert sync_res.status_code == 200
    assert sync_res.get_json()["data"]["sync"]["imported"] == 2

    # Invalid IOC rejected
    bad_ioc = client.post(
        "/api/v1/threat-intel/iocs",
        headers=eng_h,
        json={"ioc_type": "ip", "value": "999.999.999.999"},
    )
    assert bad_ioc.status_code == 400

    # Ingest event matching 203.0.113.88
    src = client.post(
        "/api/v1/sources",
        headers=eng_h,
        json={
            "name": "edge-fw",
            "source_type": "network_security",
            "parser_type": "json",
            "allowed_roles": ["security_engineer"],
        },
    ).get_json()["data"]["source"]
    client.post(
        "/api/v1/logs/ingest",
        headers={"X-Source-Key": src["ingest_key"]},
        json={
            "events": [
                {
                    "timestamp": "2026-12-17T16:00:00Z",
                    "source_ip": "203.0.113.88",
                    "event_category": "network",
                    "event_action": "outbound_connection",
                    "severity": "high",
                }
            ]
        },
    )

    match_res = client.post(
        "/api/v1/threat-intel/match",
        headers=eng_h,
        json={"source_id": src["id"]},
    )
    assert match_res.status_code == 200
    assert match_res.get_json()["data"]["matches_created"] == 1

    # Idempotent Celery re-run creates 0 duplicates
    with app.app_context():
        assert ThreatIndicator.query.count() == 2
        assert match_iocs_task.run(src["id"])["matches_created"] == 0

    # Anti-IDOR: viewer without source access sees 0 matches
    assert (
        client.get("/api/v1/threat-intel/matches", headers=viewer_h).get_json()["data"]["matches"]
        == []
    )
    assert (
        len(client.get("/api/v1/threat-intel/matches", headers=eng_h).get_json()["data"]["matches"])
        == 1
    )
