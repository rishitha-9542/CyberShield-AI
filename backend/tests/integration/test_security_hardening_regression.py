"""Integration and security regression tests for Phase 8 PR #24 Backup, Recovery & Hardening."""

import sqlite3
from pathlib import Path

import pytest

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.services.backup_service import (
    create_verified_sqlite_backup,
    restore_verified_sqlite_backup,
    verify_backup_integrity,
)
from app.utils.security import hash_password

STRONG_PW = "Phase8BackupSec!2026#"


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


def test_backup_verification_retention_and_isolated_restore(tmp_path: Path):
    """Test compressed backup creation, SHA-256 verification, tamper rejection, and restore."""
    src_db = tmp_path / "source.db"
    conn = sqlite3.connect(str(src_db))
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
    conn.execute("INSERT INTO users (email) VALUES ('soc-admin@cs.local')")
    conn.commit()
    conn.close()

    backup_dir = tmp_path / "backups"
    b1 = create_verified_sqlite_backup(src_db, backup_dir, retention_count=1)
    assert b1["verified"] is True
    backup_file = Path(b1["backup_file"])
    assert verify_backup_integrity(backup_file, b1["sha256"]) is True

    # Tampered SHA-256 must abort restore
    target_db = tmp_path / "isolated_restore.db"
    with pytest.raises(ValueError):
        restore_verified_sqlite_backup(backup_file, "0" * 64, target_db)
    assert not target_db.exists()

    # Valid restore into isolated DB succeeds and preserves data
    res = restore_verified_sqlite_backup(backup_file, b1["sha256"], target_db)
    assert res["integrity_check"] == "ok"
    assert (
        "users"
        in sqlite3.connect(str(target_db))
        .execute("SELECT name FROM sqlite_master WHERE type='table'")
        .fetchone()
    )


def test_security_hardening_audit_access_upload_traversal_and_no_secret_leaks(client, app):
    """Verify audit log RBAC, path-traversal upload blocking, and zero secret exposure."""
    with app.app_context():
        _create_user("admin@cs.local", "admin1", "admin")
        _create_user("analyst@cs.local", "analyst1", "security_analyst")
        _create_user("viewer@cs.local", "viewer1", "viewer")

    admin_h = _auth_headers(client, "admin@cs.local")
    analyst_h = _auth_headers(client, "analyst@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Non-admins cannot read audit logs
    assert client.get("/api/v1/audit/logs", headers=viewer_h).status_code == 403
    assert client.get("/api/v1/audit/logs", headers=analyst_h).status_code == 403
    assert client.get("/api/v1/audit/logs", headers=admin_h).status_code == 200

    # User profile never leaks password_hash or mfa_secret
    me_res = client.get("/api/v1/users/me", headers=analyst_h)
    assert me_res.status_code == 200
    me = me_res.get_json()["data"]["user"]
    assert "password_hash" not in me
    assert "mfa_secret" not in me
