"""Integration tests for Phase 7 PR #20 Enterprise Integrations, Webhooks & Dashboard."""

import hashlib
import hmac
import json

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password

STRONG_PW = "Phase7Integrations!2026#"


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


def test_integrations_ssrf_redaction_retries_webhooks_and_dashboard(client, app):
    """Test SSRF blocking, secret redaction, sync retries, HMAC webhooks, and dashboard."""
    with app.app_context():
        _create_user("admin@cs.local", "admin1", "admin")
        _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("viewer@cs.local", "viewer1", "viewer")

    admin_h = _auth_headers(client, "admin@cs.local")
    eng_h = _auth_headers(client, "eng@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Engineer lacks integrations:admin
    assert (
        client.post(
            "/api/v1/integrations",
            headers=eng_h,
            json={
                "name": "Jira Prod",
                "integration_type": "ticketing",
                "endpoint_url": "https://jira.example.com/rest/api/3",
            },
        ).status_code
        == 403
    )

    # SSRF URLs blocked
    for bad_url in ["http://127.0.0.1:8080/hook", "http://169.254.169.254/latest/meta-data"]:
        ssrf = client.post(
            "/api/v1/integrations",
            headers=admin_h,
            json={"name": "Bad SSRF", "integration_type": "ticketing", "endpoint_url": bad_url},
        )
        assert ssrf.status_code == 400

    # Admin creates integration with credentials & nested secret in config_json
    created = client.post(
        "/api/v1/integrations",
        headers=admin_h,
        json={
            "name": "ServiceNow SOC",
            "integration_type": "ticketing",
            "endpoint_url": "https://servicenow.example.com/api/now/table/incident",
            "credentials": "super-secret-oauth-token",
            "config_json": {"queue": "secops", "nested": {"api_key": "secret-123"}},
        },
    )
    assert created.status_code == 201
    cfg = created.get_json()["data"]
    assert cfg["has_credentials"] is True
    assert "super-secret-oauth-token" not in json.dumps(cfg)
    assert cfg["config_json"]["nested"]["api_key"] == "[REDACTED]"

    # Sync retry tracking
    fail_sync = client.post(
        f"/api/v1/integrations/{cfg['id']}/sync",
        headers=eng_h,
        json={"simulate_failure": True},
    )
    assert fail_sync.status_code == 200
    assert fail_sync.get_json()["data"]["status"] == "retrying"

    ok_sync = client.post(f"/api/v1/integrations/{cfg['id']}/sync", headers=eng_h, json={})
    assert ok_sync.status_code == 200
    assert ok_sync.get_json()["data"]["status"] == "success"

    # Webhook creation & HMAC verification + replay protection
    wh = client.post(
        "/api/v1/integrations/webhooks",
        headers=eng_h,
        json={
            "name": "SIEM Alert Webhook",
            "target_url": "https://hooks.example.com/cybershield",
            "event_types": ["alert.created"],
        },
    )
    assert wh.status_code == 201
    wh_data = wh.get_json()["data"]
    wh_id = wh_data["id"]
    signing_secret = wh_data["signing_secret_once"]

    body = json.dumps({"event": "alert.created", "alert_id": 42}).encode("utf-8")
    valid_sig = (
        "sha256=" + hmac.new(signing_secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    )

    # Invalid signature -> 403
    assert (
        client.post(
            f"/api/v1/integrations/webhooks/{wh_id}/receive",
            data=body,
            headers={"X-CyberShield-Signature": "sha256=bad", "X-CyberShield-Delivery": "del-1"},
        ).status_code
        == 403
    )

    # Valid signature -> 200
    ok_wh = client.post(
        f"/api/v1/integrations/webhooks/{wh_id}/receive",
        data=body,
        headers={"X-CyberShield-Signature": valid_sig, "X-CyberShield-Delivery": "del-1"},
    )
    assert ok_wh.status_code == 200

    # Replay same delivery_id -> 409
    dup_wh = client.post(
        f"/api/v1/integrations/webhooks/{wh_id}/receive",
        data=body,
        headers={"X-CyberShield-Signature": valid_sig, "X-CyberShield-Delivery": "del-1"},
    )
    assert dup_wh.status_code == 409

    # Enterprise dashboard summary
    dash = client.get("/api/v1/enterprise/dashboard", headers=viewer_h)
    assert dash.status_code == 200
    dash_data = dash.get_json()["data"]
    assert dash_data["integrations"]["total"] == 1
    assert dash_data["integrations"]["healthy"] == 1
