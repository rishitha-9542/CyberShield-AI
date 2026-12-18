"""Integration tests for PR #29 Defensive Incident Response Playbooks."""

from app.extensions import db
from app.models.rbac import Role
from app.models.soc import IncidentActivity, SecurityIncident
from app.models.user import User
from app.utils.security import hash_password

STRONG_PW = "Pr29Playbooks!2026#"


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


def test_defensive_playbook_seeding_attachment_and_step_completion(client, app):
    """Test playbook seeding, incident attachment, step completion, and RBAC."""
    with app.app_context():
        analyst = _create_user("analyst@cs.local", "analyst1", "security_analyst")
        _create_user("viewer@cs.local", "viewer1", "viewer")

        inc = SecurityIncident(
            incident_ref="INC-PR29-001",
            title="Suspicious Credential Activity",
            severity="high",
            priority="high",
            status="new",
            created_by=analyst.id,
        )
        db.session.add(inc)
        db.session.commit()
        inc_id = inc.id

    analyst_h = _auth_headers(client, "analyst@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Listing playbooks seeds defaults
    pbs = client.get("/api/v1/playbooks", headers=viewer_h)
    assert pbs.status_code == 200
    items = pbs.get_json()["data"]["items"]
    assert len(items) >= 3
    pb = next(p for p in items if p["code"] == "PB-TI-002")

    # Viewer cannot attach playbook
    assert (
        client.post(
            f"/api/v1/playbooks/incidents/{inc_id}/attach",
            headers=viewer_h,
            json={"playbook_id": pb["id"]},
        ).status_code
        == 403
    )

    # Analyst attaches playbook (idempotent)
    att = client.post(
        f"/api/v1/playbooks/incidents/{inc_id}/attach",
        headers=analyst_h,
        json={"playbook_id": pb["id"]},
    )
    assert att.status_code == 201
    run_id = att.get_json()["data"]["id"]
    assert att.get_json()["data"]["progress"] == "0/2"

    # Complete both steps -> run status becomes completed
    s1 = client.patch(
        f"/api/v1/playbooks/runs/{run_id}/steps/1",
        headers=analyst_h,
        json={"completed": True, "notes": "Verified feed confidence 90"},
    )
    assert s1.status_code == 200
    assert s1.get_json()["data"]["status"] == "in_progress"

    s2 = client.patch(
        f"/api/v1/playbooks/runs/{run_id}/steps/2",
        headers=analyst_h,
        json={"completed": True, "notes": "Scoped to auth-gw-01"},
    )
    assert s2.status_code == 200
    assert s2.get_json()["data"]["status"] == "completed"
    assert s2.get_json()["data"]["progress"] == "2/2"

    with app.app_context():
        assert IncidentActivity.query.filter_by(incident_id=inc_id).count() >= 3
