"""Tests for GET /api/v1/compliance/assessments/summary."""

from datetime import timedelta

from app.extensions import db
from app.models.compliance import (
    ComplianceAssessment,
    ComplianceControl,
    ComplianceFramework,
    ComplianceGap,
)
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import create_jwt_token


def test_compliance_assessments_summary(app, client):
    """Ensure summary endpoint enforces auth and aggregates assessments and gaps."""
    unauth = client.get("/api/v1/compliance/assessments/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="comp-summary@cybershield.local",
            username="comp_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        fw = ComplianceFramework(
            code="NIST-CSF-TEST",
            name="NIST CSF Test",
            version="2.0",
        )
        db.session.add(fw)
        db.session.flush()

        ctrl = ComplianceControl(
            framework_id=fw.id,
            control_code="PR.AC-1",
            title="Identity and Access Management",
        )
        db.session.add(ctrl)
        db.session.flush()

        db.session.add_all(
            [
                ComplianceAssessment(
                    framework_id=fw.id,
                    control_id=ctrl.id,
                    assessor_id=user.id,
                    status="implemented",
                    verification_type="configured_attestation",
                ),
                ComplianceAssessment(
                    framework_id=fw.id,
                    control_id=ctrl.id,
                    assessor_id=user.id,
                    status="partially_implemented",
                    verification_type="automated_telemetry",
                ),
            ]
        )
        db.session.add_all(
            [
                ComplianceGap(
                    framework_id=fw.id,
                    control_id=ctrl.id,
                    title="Missing MFA audit",
                    severity="high",
                    status="open",
                ),
                ComplianceGap(
                    framework_id=fw.id,
                    control_id=ctrl.id,
                    title="Closed documentation gap",
                    severity="low",
                    status="closed",
                ),
            ]
        )
        db.session.commit()
        fw_id = fw.id
        token, _, _ = create_jwt_token(
            user_id=user.id,
            token_type="access",
            expires_delta=timedelta(minutes=15),
        )

    resp = client.get(
        f"/api/v1/compliance/assessments/summary?framework_id={fw_id}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["framework_id"] == fw_id
    assert data["total_assessments"] == 2
    assert data["assessments_by_status"] == {
        "implemented": 1,
        "partially_implemented": 1,
    }
    assert data["assessments_by_verification_type"] == {
        "configured_attestation": 1,
        "automated_telemetry": 1,
    }
    assert data["total_gaps"] == 2
    assert data["open_gaps"] == 1
    assert data["open_gaps_by_severity"] == {"high": 1}
