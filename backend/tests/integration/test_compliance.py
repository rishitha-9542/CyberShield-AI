"""Integration tests for Phase 7 PR #18 Compliance Framework & Control Management."""

from app.extensions import db
from app.models.logs import LogSource
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password

STRONG_PW = "Phase7Compliance!2026#"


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


def test_compliance_frameworks_assessments_evidence_and_scoring(client, app):
    """Test framework seeding, assessments, evidence provenance, gaps, and score math."""
    with app.app_context():
        admin = _create_user("admin@cs.local", "admin1", "admin")
        _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("analyst@cs.local", "analyst1", "security_analyst")

        restricted_src = LogSource(
            name="Restricted Audit Vault",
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
    eng_h = _auth_headers(client, "eng@cs.local")
    analyst_h = _auth_headers(client, "analyst@cs.local")

    # Listing frameworks auto-seeds ISO 27001, NIST CSF, CIS Controls
    fw_res = client.get("/api/v1/compliance/frameworks", headers=analyst_h)
    assert fw_res.status_code == 200
    items = fw_res.get_json()["data"]["items"]
    codes = {f["code"] for f in items}
    assert {"ISO_27001", "NIST_CSF", "CIS_CONTROLS"}.issubset(codes)
    iso_fw = next(f for f in items if f["code"] == "ISO_27001")
    assert "does not constitute formal regulatory certification" in iso_fw["disclaimer"]

    # Fetch ISO 27001 controls
    ctrl_res = client.get(
        f"/api/v1/compliance/frameworks/{iso_fw['framework_id']}/controls", headers=analyst_h
    )
    assert ctrl_res.status_code == 200
    controls = ctrl_res.get_json()["data"]["controls"]
    assert len(controls) == 3

    # Analyst cannot assess controls (read-only compliance)
    assert (
        client.post(
            f"/api/v1/compliance/controls/{controls[0]['id']}/assessments",
            headers=analyst_h,
            json={"status": "implemented"},
        ).status_code
        == 403
    )

    # Engineer assesses 1st control as implemented (automated_signal), 2nd as partially_implemented
    a1 = client.post(
        f"/api/v1/compliance/controls/{controls[0]['id']}/assessments",
        headers=eng_h,
        json={
            "status": "implemented",
            "verification_type": "configured_attestation",
            "notes": "RBAC policy reviewed",
        },
    )
    assert a1.status_code == 201
    a1_id = a1.get_json()["data"]["id"]

    # Attach evidence with provenance
    ev = client.post(
        f"/api/v1/compliance/assessments/{a1_id}/evidence",
        headers=eng_h,
        json={
            "evidence_type": "document_ref",
            "title": "RBAC Matrix Policy v2",
            "provenance_source": "Internal Policy Repository",
            "reference_uri": "https://intranet.local/policies/rbac-v2",
        },
    )
    assert ev.status_code == 201

    a2 = client.post(
        f"/api/v1/compliance/controls/{controls[1]['id']}/assessments",
        headers=eng_h,
        json={
            "status": "partially_implemented",
            "verification_type": "automated_signal",
            "notes": "2 of 3 log sources streaming",
        },
    )
    assert a2.status_code == 201

    # Create gap on 3rd control
    gap = client.post(
        f"/api/v1/compliance/controls/{controls[2]['id']}/gaps",
        headers=eng_h,
        json={"title": "Missing automated vulnerability scan on legacy subnet", "severity": "high"},
    )
    assert gap.status_code == 201

    # Score should be (1.0 + 0.5 + 0.0) / 3 = 50.0%
    updated_fw = client.get(
        f"/api/v1/compliance/frameworks/{iso_fw['framework_id']}/controls", headers=eng_h
    ).get_json()["data"]["framework"]
    assert updated_fw["readiness_score_percent"] == 50.0
    assert updated_fw["open_gaps_count"] == 1

    # Admin creates source-restricted control; analyst cannot see it in controls list
    scoped_ctrl = client.post(
        f"/api/v1/compliance/frameworks/{iso_fw['framework_id']}/controls",
        headers=admin_h,
        json={
            "control_code": "A.99.1",
            "title": "Restricted Vault Control",
            "source_id": restricted_src_id,
        },
    )
    assert scoped_ctrl.status_code == 201

    analyst_ctrls = client.get(
        f"/api/v1/compliance/frameworks/{iso_fw['framework_id']}/controls", headers=analyst_h
    ).get_json()["data"]["controls"]
    assert all(c["control_code"] != "A.99.1" for c in analyst_ctrls)
    assert (
        len(
            client.get("/api/v1/compliance/assessments", headers=analyst_h).get_json()["data"][
                "items"
            ]
        )
        == 2
    )
    assert (
        len(client.get("/api/v1/compliance/gaps", headers=analyst_h).get_json()["data"]["items"])
        == 1
    )
