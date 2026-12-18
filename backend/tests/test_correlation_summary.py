"""Tests for GET /api/v1/correlation/summary."""

from datetime import datetime, timedelta, timezone

from app.extensions import db
from app.models.correlation import CorrelationGroup, CorrelationRule
from app.models.logs import LogSource
from app.models.rbac import Role
from app.models.user import User
from app.utils.security import create_jwt_token


def test_correlation_summary_requires_auth_and_aggregates(app, client):
    """Ensure correlation summary enforces auth and returns RBAC-scoped metrics."""
    unauth = client.get("/api/v1/correlation/summary")
    assert unauth.status_code == 401

    with app.app_context():
        admin_role = Role.query.filter_by(name="admin").first()
        user = User(
            email="corr-summary@cybershield.local",
            username="corr_summary_admin",
            password_hash="hashed",
            is_active=True,
        )
        user.roles.append(admin_role)
        db.session.add(user)
        db.session.flush()

        source = LogSource(
            name="corr-summary-src",
            source_type="linux_auth",
            owner_id=user.id,
        )
        db.session.add(source)
        db.session.flush()

        rule = CorrelationRule(
            name="Cross-Source SSH Pivot",
            group_by_field="source_ip",
            window_minutes=30,
            min_distinct_sources=2,
            min_events=3,
            severity="high",
            is_enabled=True,
            created_by=user.id,
        )
        db.session.add(rule)
        db.session.flush()

        now = datetime.now(timezone.utc)
        db.session.add(
            CorrelationGroup(
                rule_id=rule.id,
                dedup_key="corr-sum-key-1",
                entity_field="source_ip",
                entity_value="198.51.100.42",
                source_ids=[source.id],
                event_count=6,
                ioc_match_count=2,
                enriched_risk_score=82.5,
                explanation="Observed across authorized telemetry",
                first_seen_at=now - timedelta(minutes=15),
                last_seen_at=now,
            )
        )
        db.session.commit()
        token, _, _ = create_jwt_token(
            user_id=user.id,
            token_type="access",
            expires_delta=timedelta(minutes=15),
        )

    resp = client.get(
        "/api/v1/correlation/summary",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.get_json()["data"]
    assert data["total_rules"] == 1
    assert data["enabled_rules"] == 1
    assert data["total_groups"] == 1
    assert data["high_risk_groups"] == 1
    assert data["total_correlated_events"] == 6
    assert data["total_ioc_matches"] == 2
    assert data["by_entity_field"] == {"source_ip": 1}
