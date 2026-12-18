"""Integration tests for PR #28 Threat Intel IOC Lookup, Bulk Import & Expiration."""

from datetime import datetime, timedelta, timezone

from app.extensions import db
from app.models.rbac import Role
from app.models.threat_intel import ThreatIndicator
from app.models.user import User
from app.utils.security import hash_password, hash_token

STRONG_PW = "Pr28ThreatIntel!2026#"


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


def test_ioc_bulk_import_lookup_and_expiration_sweep(client, app):
    """Test IOC bulk import validation, active observable lookup, and stale expiration."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("viewer@cs.local", "viewer1", "viewer")

        stale_ind = ThreatIndicator(
            ioc_type="ip",
            value="198.51.100.250",
            value_hash=hash_token("198.51.100.250"),
            confidence=70,
            severity="medium",
            is_active=True,
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
        )
        db.session.add(stale_ind)
        db.session.commit()

    eng_h = _auth_headers(client, "eng@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Viewer cannot bulk import or expire IOCs
    assert (
        client.post(
            "/api/v1/threat-intel/iocs/bulk",
            headers=viewer_h,
            json={"items": [{"ioc_type": "ip", "value": "203.0.113.55"}]},
        ).status_code
        == 403
    )

    # Bulk import with 2 valid and 1 invalid IOC
    bulk = client.post(
        "/api/v1/threat-intel/iocs/bulk",
        headers=eng_h,
        json={
            "items": [
                {"ioc_type": "ip", "value": "203.0.113.55", "severity": "high", "confidence": 90},
                {"ioc_type": "domain", "value": "C2.Evil-Domain.example", "severity": "critical"},
                {"ioc_type": "ip", "value": "not-an-ip"},
            ]
        },
    )
    assert bulk.status_code == 200
    bdata = bulk.get_json()["data"]
    assert bdata["imported"] == 2
    assert bdata["error_count"] == 1

    # Lookup normalizes case and finds active IOC
    found = client.get("/api/v1/threat-intel/lookup?value=c2.evil-domain.example", headers=viewer_h)
    assert found.status_code == 200
    assert found.get_json()["data"]["found"] is True
    assert found.get_json()["data"]["indicator"]["severity"] == "critical"

    # Expired indicator is not returned as active in lookup and gets swept by /expire
    stale_lookup = client.get("/api/v1/threat-intel/lookup?value=198.51.100.250", headers=viewer_h)
    assert stale_lookup.status_code == 200
    assert stale_lookup.get_json()["data"]["found"] is False

    sweep = client.post("/api/v1/threat-intel/iocs/expire", headers=eng_h)
    assert sweep.status_code == 200
    assert sweep.get_json()["data"]["expired_count"] == 1
