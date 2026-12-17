"""Security tests for Phase 3 log source secret redaction and anti-IDOR RBAC."""

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password

STRONG_PW = "SecurityHardening!2026#"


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


def test_config_json_recursive_secret_redaction_and_key_disclosure(client, app):
    """Nested secrets in config_json are redacted and ingest_key is only shown on creation."""
    with app.app_context():
        _create_user("eng1@cs.local", "eng1", "security_engineer")

    eng_h = _auth_headers(client, "eng1@cs.local")
    nested_config = {
        "region": "us-east-1",
        "tls_enabled": True,
        "password": "top-secret-password",
        "api_key": "ak_live_99999",
        "auth": {
            "mode": "mtls",
            "private_key": "-----BEGIN PRIVATE KEY-----abc",
            "client_secret": "cs_secret_123",
        },
        "endpoints": [
            {"host": "siem-01.internal", "bearer_token": "tok_xyz", "port": 6514},
        ],
    }

    create_res = client.post(
        "/api/v1/sources",
        headers=eng_h,
        json={
            "name": "nested-secret-src",
            "source_type": "network_security",
            "parser_type": "json",
            "config_json": nested_config,
        },
    )
    assert create_res.status_code == 201
    created = create_res.get_json()["data"]["source"]
    assert "ingest_key" in created
    assert "ingest_key_hash" not in created
    assert created["config_json"]["region"] == "us-east-1"
    assert created["config_json"]["tls_enabled"] is True
    assert created["config_json"]["password"] == "[REDACTED]"
    assert created["config_json"]["api_key"] == "[REDACTED]"
    assert created["config_json"]["auth"]["mode"] == "mtls"
    assert created["config_json"]["auth"]["private_key"] == "[REDACTED]"
    assert created["config_json"]["auth"]["client_secret"] == "[REDACTED]"
    assert created["config_json"]["endpoints"][0]["host"] == "siem-01.internal"
    assert created["config_json"]["endpoints"][0]["bearer_token"] == "[REDACTED]"

    # Subsequent GET/LIST/PATCH never return ingest_key or secrets
    get_res = client.get(f"/api/v1/sources/{created['id']}", headers=eng_h)
    assert get_res.status_code == 200
    fetched = get_res.get_json()["data"]["source"]
    assert "ingest_key" not in fetched
    assert "ingest_key_hash" not in fetched
    assert fetched["config_json"]["auth"]["private_key"] == "[REDACTED]"


def test_source_ownership_and_anti_idor_enforcement(client, app):
    """Restricted sources, batches, parsing errors, and events cannot be accessed via IDOR."""
    with app.app_context():
        _create_user("admin@cs.local", "admin1", "admin")
        _create_user("eng_owner@cs.local", "eng_owner", "security_engineer")
        _create_user("eng_other@cs.local", "eng_other", "security_engineer")
        _create_user("analyst@cs.local", "analyst1", "security_analyst")

    admin_h = _auth_headers(client, "admin@cs.local")
    owner_h = _auth_headers(client, "eng_owner@cs.local")
    other_h = _auth_headers(client, "eng_other@cs.local")
    analyst_h = _auth_headers(client, "analyst@cs.local")

    # Owner creates a restricted source only for admin (not security_analyst or other engineers)
    src_res = client.post(
        "/api/v1/sources",
        headers=owner_h,
        json={
            "name": "restricted-vault-logs",
            "source_type": "authentication",
            "parser_type": "json",
            "allowed_roles": ["admin"],
        },
    )
    assert src_res.status_code == 201
    src = src_res.get_json()["data"]["source"]
    src_id = src["id"]

    # Owner ingests 1 valid event and 1 malformed event
    ingest_res = client.post(
        "/api/v1/logs/ingest",
        headers={"X-Source-Key": src["ingest_key"]},
        json={
            "events": [
                {
                    "timestamp": "2026-12-17T15:00:00Z",
                    "event_category": "authentication",
                    "event_action": "vault_unseal",
                    "severity": "high",
                },
                "malformed-record",
            ]
        },
    )
    assert ingest_res.status_code == 202
    batch_id = ingest_res.get_json()["data"]["batch"]["id"]

    # Find event ID as owner
    ev_id = client.get("/api/v1/logs", headers=owner_h).get_json()["data"]["events"][0]["id"]

    # Other engineer & analyst cannot list, view, update, or deactivate the restricted source
    assert client.get("/api/v1/sources", headers=other_h).get_json()["data"]["sources"] == []
    assert client.get(f"/api/v1/sources/{src_id}", headers=other_h).status_code == 403
    assert client.get(f"/api/v1/sources/{src_id}", headers=analyst_h).status_code == 403
    assert (
        client.patch(
            f"/api/v1/sources/{src_id}",
            headers=other_h,
            json={"description": "hijacked"},
        ).status_code
        == 403
    )
    assert client.delete(f"/api/v1/sources/{src_id}", headers=other_h).status_code == 403

    # Other engineer & analyst cannot view restricted batches, errors, events, or stats
    assert client.get("/api/v1/logs/batches", headers=other_h).get_json()["data"]["batches"] == []
    assert client.get(f"/api/v1/logs/batches/{batch_id}", headers=other_h).status_code == 403
    assert client.get(f"/api/v1/logs/batches/{batch_id}/errors", headers=other_h).status_code == 403
    assert client.post(f"/api/v1/logs/batches/{batch_id}/retry", headers=other_h).status_code == 403
    assert client.get("/api/v1/logs", headers=analyst_h).get_json()["data"]["events"] == []
    assert client.get(f"/api/v1/logs/{ev_id}", headers=analyst_h).status_code == 403
    assert (
        client.get("/api/v1/logs/stats", headers=analyst_h).get_json()["data"]["total_events"] == 0
    )

    # Admin has full access to restricted source, batch, errors, and event
    assert client.get(f"/api/v1/sources/{src_id}", headers=admin_h).status_code == 200
    assert client.get(f"/api/v1/logs/batches/{batch_id}", headers=admin_h).status_code == 200
    assert client.get(f"/api/v1/logs/batches/{batch_id}/errors", headers=admin_h).status_code == 200
    assert client.get(f"/api/v1/logs/{ev_id}", headers=admin_h).status_code == 200
    assert client.get("/api/v1/logs/stats", headers=admin_h).get_json()["data"]["total_events"] == 1
