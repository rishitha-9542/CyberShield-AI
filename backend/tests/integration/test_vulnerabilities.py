"""Integration tests for Phase 7 PR #16 Vulnerability Management."""

from app.extensions import db
from app.models.logs import LogSource
from app.models.rbac import Role
from app.models.threat_intel import ThreatIndicator
from app.models.user import User
from app.utils.security import hash_password, hash_token

STRONG_PW = "Phase7VulnMgmt!2026#"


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


def test_vulnerability_lifecycle_validation_and_prioritization(client, app):
    """Test CVE/CVSS validation, asset association, TI prioritization, and RBAC."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("viewer@cs.local", "viewer1", "viewer")
        ind = ThreatIndicator(
            ioc_type="domain",
            value="CVE-2025-12345.exploit-tracker.example",
            value_hash=hash_token("CVE-2025-12345.exploit-tracker.example"),
            confidence=90,
            severity="high",
            is_active=True,
        )
        db.session.add(ind)
        db.session.commit()

    eng_h = _auth_headers(client, "eng@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Viewer cannot create vulnerability
    assert (
        client.post(
            "/api/v1/vulnerabilities",
            headers=viewer_h,
            json={"title": "Test", "cve_id": "CVE-2025-12345"},
        ).status_code
        == 403
    )

    # Invalid CVE format rejected
    bad_cve = client.post(
        "/api/v1/vulnerabilities",
        headers=eng_h,
        json={"title": "Bad CVE", "cve_id": "NOT-A-CVE"},
    )
    assert bad_cve.status_code == 400

    # Invalid CVSS score rejected
    bad_cvss = client.post(
        "/api/v1/vulnerabilities",
        headers=eng_h,
        json={"title": "Bad CVSS", "cvss_score": 11.5},
    )
    assert bad_cvss.status_code == 400

    # Create valid vulnerability with omitted CVSS (must remain None)
    no_cvss = client.post(
        "/api/v1/vulnerabilities",
        headers=eng_h,
        json={"title": "Config Drift", "severity": "medium"},
    )
    assert no_cvss.status_code == 201
    assert no_cvss.get_json()["data"]["cvss_score"] is None

    # Create CVE vulnerability with critical asset & TI boost
    created = client.post(
        "/api/v1/vulnerabilities",
        headers=eng_h,
        json={
            "cve_id": "cve-2025-12345",
            "title": "OpenSSL Buffer Issue",
            "cvss_score": 7.5,
            "source": "nvd_import",
            "remediation_recommendation": "Upgrade OpenSSL to patched release",
            "assets": [
                {"asset_identifier": "edge-gw-01", "criticality": "critical", "asset_type": "host"}
            ],
            "references": [
                {"url": "https://nvd.nist.gov/vuln/detail/CVE-2025-12345", "title": "NVD"}
            ],
        },
    )
    assert created.status_code == 201
    data = created.get_json()["data"]
    assert data["cve_id"] == "CVE-2025-12345"
    assert data["severity"] == "high"
    # 75.0 base + 15.0 critical asset + 10.0 TI boost = 100.0
    assert data["priority_score"] == 100.0
    assert data["priority_explanation"]["threat_intel_boost"] == 10.0

    # List & filter
    listed = client.get("/api/v1/vulnerabilities?severity=high&search=OpenSSL", headers=viewer_h)
    assert listed.status_code == 200
    assert listed.get_json()["data"]["total"] == 1
    vuln_id = listed.get_json()["data"]["items"][0]["id"]

    # Add another asset & update status
    add_asset = client.post(
        f"/api/v1/vulnerabilities/{vuln_id}/assets",
        headers=eng_h,
        json={"asset_identifier": "db-01", "criticality": "high"},
    )
    assert add_asset.status_code == 201
    patched = client.patch(
        f"/api/v1/vulnerabilities/{vuln_id}",
        headers=eng_h,
        json={"status": "in_progress", "remediation_recommendation": "Patch applied in staging"},
    )
    assert patched.status_code == 200
    assert patched.get_json()["data"]["status"] == "in_progress"


def test_vulnerability_import_exceptions_and_anti_idor(client, app):
    """Test authorized import deduplication, exception approval SoD, and source anti-IDOR."""
    with app.app_context():
        admin = _create_user("admin@cs.local", "admin1", "admin")
        _create_user("analyst@cs.local", "analyst1", "security_analyst")
        _create_user("eng2@cs.local", "eng2", "security_engineer")

        restricted_src = LogSource(
            name="Restricted Finance Host",
            source_type="linux_system",
            parser_type="json",
            owner_id=admin.id,
            allowed_roles=["admin"],
            is_active=True,
        )
        db.session.add(restricted_src)
        db.session.commit()
        restricted_src_id = restricted_src.id

    admin_h = _auth_headers(client, "admin@cs.local")
    analyst_h = _auth_headers(client, "analyst@cs.local")
    eng_h = _auth_headers(client, "eng2@cs.local")

    # Import batch with 1 valid, 1 invalid CVE
    imp = client.post(
        "/api/v1/vulnerabilities/import",
        headers=analyst_h,
        json={
            "records": [
                {
                    "cve_id": "CVE-2024-9999",
                    "title": "SSH Vulnerability",
                    "cvss_score": 6.5,
                    "source": "scanner_import",
                    "assets": [{"asset_identifier": "app-01", "criticality": "high"}],
                },
                {"cve_id": "BAD", "title": "Invalid record"},
            ]
        },
    )
    assert imp.status_code == 200
    imp_data = imp.get_json()["data"]
    assert imp_data["created"] == 1
    assert len(imp_data["errors"]) == 1

    # Re-import same CVE merges new asset without duplicate CVE
    imp2 = client.post(
        "/api/v1/vulnerabilities/import",
        headers=analyst_h,
        json={
            "records": [
                {
                    "cve_id": "CVE-2024-9999",
                    "title": "SSH Vulnerability",
                    "assets": [{"asset_identifier": "app-02", "criticality": "medium"}],
                }
            ]
        },
    )
    assert imp2.status_code == 200
    assert imp2.get_json()["data"]["updated"] == 1

    vulns = client.get(
        "/api/v1/vulnerabilities?search=CVE-2024-9999", headers=analyst_h
    ).get_json()["data"]["items"]
    vuln_id = vulns[0]["id"]
    assert vulns[0]["affected_asset_count"] == 2

    # Analyst requests risk acceptance exception
    exc_res = client.post(
        f"/api/v1/vulnerabilities/{vuln_id}/exceptions",
        headers=analyst_h,
        json={
            "exception_type": "risk_acceptance",
            "justification": "Compensating WAF rule deployed pending maintenance window",
        },
    )
    assert exc_res.status_code == 201
    exc_id = exc_res.get_json()["data"]["id"]

    # Analyst lacks remediation:approve
    assert (
        client.patch(
            f"/api/v1/vulnerabilities/exceptions/{exc_id}/review",
            headers=analyst_h,
            json={"decision": "approved"},
        ).status_code
        == 403
    )

    # Engineer approves exception
    approve_res = client.patch(
        f"/api/v1/vulnerabilities/exceptions/{exc_id}/review",
        headers=eng_h,
        json={"decision": "approved"},
    )
    assert approve_res.status_code == 200
    assert approve_res.get_json()["data"]["status"] == "approved"

    # Admin creates source-scoped vulnerability -> analyst cannot access (403 IDOR prevention)
    scoped = client.post(
        "/api/v1/vulnerabilities",
        headers=admin_h,
        json={
            "title": "Restricted Kernel Issue",
            "severity": "critical",
            "source_id": restricted_src_id,
        },
    )
    assert scoped.status_code == 201
    scoped_id = scoped.get_json()["data"]["id"]

    assert client.get(f"/api/v1/vulnerabilities/{scoped_id}", headers=analyst_h).status_code == 403
    assert client.get(f"/api/v1/vulnerabilities/{scoped_id}", headers=admin_h).status_code == 200
