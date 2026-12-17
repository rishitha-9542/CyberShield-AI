"""Integration tests for Phase 7 PR #19 Enterprise Reports & Analytics."""

from app.extensions import db
from app.models.logs import LogSource
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password

STRONG_PW = "Phase7Reporting!2026#"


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


def test_enterprise_reporting_csv_pdf_schedules_and_anti_idor(client, app):
    """Test real-DB report accuracy, CSV formula escaping, PDF export, schedules, and anti-IDOR."""
    with app.app_context():
        admin = _create_user("admin@cs.local", "admin1", "admin")
        _create_user("analyst@cs.local", "analyst1", "security_analyst")
        _create_user("viewer@cs.local", "viewer1", "viewer")

        restricted_src = LogSource(
            name="Restricted Report Source",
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
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Seed a vulnerability so report metrics reflect real DB records
    assert (
        client.post(
            "/api/v1/vulnerabilities",
            headers=analyst_h,
            json={"cve_id": "CVE-2025-7777", "title": "Kernel Race", "cvss_score": 9.1},
        ).status_code
        == 201
    )

    # Viewer cannot generate report
    assert (
        client.post(
            "/api/v1/reports/generate",
            headers=viewer_h,
            json={"report_type": "security_posture"},
        ).status_code
        == 403
    )

    # Generate report with formula-like title to test CSV neutralization
    gen = client.post(
        "/api/v1/reports/generate",
        headers=analyst_h,
        json={"title": '=HYPERLINK("http://bad.local")', "report_type": "security_posture"},
    )
    assert gen.status_code == 201
    rep_data = gen.get_json()["data"]
    rep_id = rep_data["id"]
    assert rep_data["summary_json"]["metrics"]["vulnerabilities"]["critical"] == 1
    assert "methodology" in rep_data["summary_json"]
    assert "limitations" in rep_data["summary_json"]

    # CSV export neutralizes leading '='
    csv_res = client.get(f"/api/v1/reports/{rep_id}/export?format=csv", headers=viewer_h)
    assert csv_res.status_code == 200
    assert b"'=HYPERLINK" in csv_res.data

    # PDF export returns valid PDF bytes
    pdf_res = client.get(f"/api/v1/reports/{rep_id}/export?format=pdf", headers=viewer_h)
    assert pdf_res.status_code == 200
    assert pdf_res.data.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_res.data

    # Schedule creation & eager Celery execution
    sched = client.post(
        "/api/v1/reports/schedules",
        headers=analyst_h,
        json={"name": "Weekly Vuln Digest", "report_type": "vulnerability", "export_format": "csv"},
    )
    assert sched.status_code == 201
    sched_id = sched.get_json()["data"]["id"]

    run_res = client.post(f"/api/v1/reports/schedules/{sched_id}/run", headers=analyst_h)
    assert run_res.status_code == 200
    assert run_res.get_json()["data"]["status"] == "completed"
    assert (
        len(client.get("/api/v1/reports/schedules", headers=viewer_h).get_json()["data"]["items"])
        == 1
    )

    # Admin creates source-restricted report -> analyst cannot read or export (403 IDOR prevention)
    scoped_rep = client.post(
        "/api/v1/reports/generate",
        headers=admin_h,
        json={
            "title": "Restricted Posture",
            "report_type": "vulnerability",
            "source_id": restricted_src_id,
        },
    )
    assert scoped_rep.status_code == 201
    scoped_id = scoped_rep.get_json()["data"]["id"]
    assert client.get(f"/api/v1/reports/{scoped_id}", headers=analyst_h).status_code == 403
    assert (
        client.get(f"/api/v1/reports/{scoped_id}/export?format=csv", headers=analyst_h).status_code
        == 403
    )
    assert client.get(f"/api/v1/reports/{scoped_id}", headers=admin_h).status_code == 200
