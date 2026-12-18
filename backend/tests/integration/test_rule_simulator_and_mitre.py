"""Integration tests for PR #27 Detection Rule Dry-Run Simulator & MITRE ATT&CK Coverage."""

from datetime import datetime, timezone

from app.extensions import db
from app.models.detection import Alert, DetectionResult
from app.models.logs import IngestionBatch, LogSource, SecurityEvent
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import hash_password, hash_token

STRONG_PW = "Pr27RuleSim!2026#"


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


def test_rule_dry_run_simulator_anti_idor_and_mitre_coverage(client, app):
    """Test dry-run rule simulation without side effects, anti-IDOR, and MITRE coverage."""
    with app.app_context():
        admin = _create_user("admin@cs.local", "admin1", "admin")
        eng = _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("viewer@cs.local", "viewer1", "viewer")

        eng_src = LogSource(
            name="Eng Auth Logs",
            source_type="authentication",
            parser_type="json",
            owner_id=eng.id,
            allowed_roles=["security_engineer"],
            is_active=True,
        )
        restricted_src = LogSource(
            name="Admin Secret Logs",
            source_type="linux_system",
            parser_type="json",
            owner_id=admin.id,
            allowed_roles=["admin"],
            is_active=True,
        )
        db.session.add_all([eng_src, restricted_src])
        db.session.flush()

        b1 = IngestionBatch(source_id=eng_src.id, ingest_mode="rest", status="completed")
        b2 = IngestionBatch(source_id=restricted_src.id, ingest_mode="rest", status="completed")
        db.session.add_all([b1, b2])
        db.session.flush()

        ev1 = SecurityEvent(
            batch_id=b1.id,
            source_id=eng_src.id,
            event_hash=hash_token("sim-ev-1"),
            event_timestamp=datetime.now(timezone.utc),
            hostname="auth-01",
            source_ip="203.0.113.10",
            event_category="authentication",
            event_action="login_failed",
            severity="high",
            parser_name="json",
            parser_version="1.0",
            raw_event="{}",
        )
        ev2 = SecurityEvent(
            batch_id=b2.id,
            source_id=restricted_src.id,
            event_hash=hash_token("sim-ev-2"),
            event_timestamp=datetime.now(timezone.utc),
            hostname="vault-01",
            source_ip="203.0.113.99",
            event_category="authentication",
            event_action="login_failed",
            severity="critical",
            parser_name="json",
            parser_version="1.0",
            raw_event="{}",
        )
        db.session.add_all([ev1, ev2])
        db.session.commit()
        restricted_src_id = restricted_src.id

    eng_h = _auth_headers(client, "eng@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Viewer cannot simulate rules
    assert (
        client.post(
            "/api/v1/rules/simulate",
            headers=viewer_h,
            json={
                "condition_json": {
                    "logic": "AND",
                    "conditions": [
                        {"field": "event_action", "operator": "eq", "value": "login_failed"}
                    ],
                }
            },
        ).status_code
        == 403
    )

    # Engineer simulates against authorized sources -> matches only ev1, creates 0 alerts/results
    sim = client.post(
        "/api/v1/rules/simulate",
        headers=eng_h,
        json={
            "condition_json": {
                "logic": "AND",
                "conditions": [
                    {"field": "event_action", "operator": "eq", "value": "login_failed"}
                ],
            }
        },
    )
    assert sim.status_code == 200
    sim_data = sim.get_json()["data"]
    assert sim_data["dry_run"] is True
    assert sim_data["matched_count"] == 1
    assert sim_data["matched_events"][0]["hostname"] == "auth-01"

    with app.app_context():
        assert DetectionResult.query.count() == 0
        assert Alert.query.count() == 0

    # Engineer cannot simulate against restricted source_id (403 IDOR)
    assert (
        client.post(
            "/api/v1/rules/simulate",
            headers=eng_h,
            json={
                "source_id": restricted_src_id,
                "condition_json": {
                    "logic": "AND",
                    "conditions": [
                        {"field": "event_action", "operator": "eq", "value": "login_failed"}
                    ],
                },
            },
        ).status_code
        == 403
    )

    # MITRE ATT&CK coverage endpoint
    cov = client.get("/api/v1/rules/mitre-coverage", headers=viewer_h)
    assert cov.status_code == 200
    cov_data = cov.get_json()["data"]
    assert cov_data["total_rules"] >= 1
    assert len(cov_data["tactics"]) >= 1
