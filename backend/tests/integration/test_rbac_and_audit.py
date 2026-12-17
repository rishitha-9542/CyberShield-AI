"""Integration tests for RBAC, user/role administration, and audit logging."""

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password

STRONG_PW = "AdminShield!2026#Sec"


def _create_user_with_role(email: str, username: str, role_name: str) -> User:
    role = Role.query.filter_by(name=role_name).first()
    user = User(
        email=email,
        username=username,
        full_name=role_name.title(),
        password_hash=hash_password(STRONG_PW),
        roles=[role],
    )
    db.session.add(user)
    db.session.commit()
    return user


def _login_headers(client, email: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW})
    token = res.get_json()["data"]["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_rbac_forbidden_for_viewer_and_analyst(client, app):
    """Non-admin roles are blocked (403) from admin user/role/audit endpoints."""
    with app.app_context():
        _create_user_with_role("viewer@cs.local", "viewer1", "viewer")
        _create_user_with_role("analyst@cs.local", "analyst1", "security_analyst")

    # Unauthenticated returns 401
    assert client.get("/api/v1/users").status_code == 401

    viewer_h = _login_headers(client, "viewer@cs.local")
    analyst_h = _login_headers(client, "analyst@cs.local")

    assert client.get("/api/v1/users", headers=viewer_h).status_code == 403
    assert client.get("/api/v1/roles", headers=analyst_h).status_code == 403
    assert client.get("/api/v1/audit/logs", headers=analyst_h).status_code == 403
    assert client.get("/api/v1/users/me", headers=viewer_h).status_code == 200


def test_admin_user_role_and_audit_workflows(client, app):
    """Admin can create/update users, create/update roles, and query audit logs."""
    with app.app_context():
        _create_user_with_role("admin@cs.local", "admin1", "admin")

    admin_h = _login_headers(client, "admin@cs.local")

    # Create a security_engineer user
    create_res = client.post(
        "/api/v1/users",
        headers=admin_h,
        json={
            "email": "eng@cs.local",
            "username": "eng1",
            "full_name": "Sec Eng",
            "password": STRONG_PW,
            "roles": ["security_engineer"],
        },
    )
    assert create_res.status_code == 201
    eng_id = create_res.get_json()["data"]["user"]["id"]

    # Update user role & status
    patch_res = client.patch(
        f"/api/v1/users/{eng_id}",
        headers=admin_h,
        json={"roles": ["security_analyst"], "is_active": False},
    )
    assert patch_res.status_code == 200
    assert patch_res.get_json()["data"]["user"]["is_active"] is False

    # Create custom role and update permissions
    role_res = client.post(
        "/api/v1/roles",
        headers=admin_h,
        json={"name": "soc_auditor", "description": "Audit viewer", "permissions": ["audit:read"]},
    )
    assert role_res.status_code == 201
    role_id = role_res.get_json()["data"]["role"]["id"]

    perm_res = client.patch(
        f"/api/v1/roles/{role_id}/permissions",
        headers=admin_h,
        json={"permissions": ["audit:read", "logs:read"]},
    )
    assert perm_res.status_code == 200
    assert perm_res.get_json()["data"]["role"]["permissions"] == ["audit:read", "logs:read"]

    # Query audit logs
    audit_res = client.get("/api/v1/audit/logs", headers=admin_h)
    assert audit_res.status_code == 200
    events = [e["event_type"] for e in audit_res.get_json()["data"]["logs"]]
    assert "auth.login.success" in events
    assert "user.created" in events
    assert "role.created" in events
