"""Tests for GET /api/v1/vulnerabilities/summary."""

from datetime import timedelta

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.utils.security import create_jwt_token


def test_vulnerabilities_summary_requires_auth_and_aggregates(app, client):
    """Ensure summary endpoint enforces auth and returns posture metrics."""
    unauth = client.get("/api/v1/vulnerabilities/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="vuln-summary@cybershield.local",
            username="vuln_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        db.session.add_all(
            [
                Vulnerability(
                    cve_id="CVE-2025-10001",
                    title="OpenSSL overflow",
                    severity="critical",
                    status="open",
                    cvss_score=9.8,
                    priority_score=95.0,
                    created_by_id=user.id,
                ),
                Vulnerability(
                    cve_id="CVE-2025-10002",
                    title="Outdated TLS cipher",
                    severity="medium",
                    status="remediated",
                    cvss_score=5.2,
                    priority_score=45.0,
                    created_by_id=user.id,
                ),
            ]
        )
        db.session.commit()
        token, _, _ = create_jwt_token(
            user_id=user.id,
            token_type="access",
            expires_delta=timedelta(minutes=15),
        )

    resp = client.get(
        "/api/v1/vulnerabilities/summary",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["total_vulnerabilities"] == 2
    assert data["open_vulnerabilities"] == 1
    assert data["by_severity"] == {"critical": 1, "medium": 1}
    assert data["by_status"] == {"open": 1, "remediated": 1}
    assert data["average_cvss_score"] == 7.5
    assert data["average_priority_score"] == 70.0
