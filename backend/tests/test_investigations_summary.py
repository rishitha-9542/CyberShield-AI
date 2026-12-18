"""Tests for GET /api/v1/investigations/summary."""

from datetime import timedelta

from app.extensions import db
from app.models.rbac import Role
from app.models.soc import (
    Investigation,
    InvestigationEvidence,
    InvestigationFinding,
    SecurityIncident,
)
from app.models.user import User
from app.utils.security import create_jwt_token


def test_investigations_summary_requires_auth_and_aggregates(app, client):
    """Ensure investigations summary enforces auth and aggregates findings/evidence."""
    unauth = client.get("/api/v1/investigations/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="inv-summary@cybershield.local",
            username="inv_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        inc = SecurityIncident(
            incident_ref="INC-INV-001",
            title="Suspicious outbound traffic",
            category="network",
            severity="high",
            priority="p1",
            status="investigating",
            created_by=user.id,
        )
        db.session.add(inc)
        db.session.flush()

        inv1 = Investigation(
            investigation_ref="INV-SUM-001",
            incident_id=inc.id,
            title="Analyze C2 beacon",
            status="open",
            assigned_to=None,
            created_by=user.id,
        )
        inv2 = Investigation(
            investigation_ref="INV-SUM-002",
            incident_id=inc.id,
            title="Completed triage",
            status="closed",
            assigned_to=user.id,
            created_by=user.id,
        )
        db.session.add_all([inv1, inv2])
        db.session.flush()

        db.session.add(
            InvestigationFinding(
                investigation_id=inv1.id,
                finding_type="observed_fact",
                title="Confirmed DNS query",
                description="Observed DNS query to IOC domain",
                author_id=user.id,
            )
        )
        db.session.add(
            InvestigationEvidence(
                investigation_id=inv1.id,
                evidence_type="event",
                reference_id="evt-9001",
                summary="DNS query log",
                added_by_id=user.id,
            )
        )
        db.session.commit()
        token, _, _ = create_jwt_token(
            user_id=user.id,
            token_type="access",
            expires_delta=timedelta(minutes=15),
        )

    resp = client.get(
        "/api/v1/investigations/summary",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["total_investigations"] == 2
    assert data["open_investigations"] == 1
    assert data["unassigned_open_investigations"] == 1
    assert data["by_status"] == {"open": 1, "closed": 1}
    assert data["total_findings"] == 1
    assert data["total_evidence_items"] == 1
