"""Integration tests for Phase 8 PR #22 Celery, Beat, Retry, Dead-Letter & Webhook Delivery."""

from unittest.mock import MagicMock, patch

from app.extensions import celery_app, db
from app.models.rbac import Role
from app.models.soc import Notification
from app.models.user import User
from app.tasks.reliability_tasks import (
    compute_exponential_backoff,
    dispatch_reliable_task,
    execute_with_idempotency,
    threat_intel_periodic_sync_task,
)
from app.utils.security import hash_password

STRONG_PW = "Phase8Reliability!2026#"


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


def test_idempotency_exponential_backoff_and_dead_letter_notification(app):
    """Test duplicate skipping, bounded exponential backoff, and dead-letter alerting."""
    assert compute_exponential_backoff(1) == 5
    assert compute_exponential_backoff(2) == 10
    assert compute_exponential_backoff(10) == 300

    with app.app_context():
        admin = _create_user("admin@cs.local", "admin1", "admin")

        # Idempotent execution skips duplicate after completion
        calls = {"count": 0}

        def _ok():
            calls["count"] += 1
            return {"ok": True}

        r1 = execute_with_idempotency("sync.test", "idem-1", _ok)
        r2 = execute_with_idempotency("sync.test", "idem-1", _ok)
        assert r1["status"] == "completed"
        assert r2["status"] == "skipped_duplicate"
        assert calls["count"] == 1

        # Failing task transitions retrying -> dead_letter and notifies admin
        def _fail():
            raise RuntimeError("Upstream 503")

        f1 = execute_with_idempotency("sync.fail", "idem-fail", _fail, max_retries=2)
        assert f1["status"] == "retrying"
        f2 = execute_with_idempotency("sync.fail", "idem-fail", _fail, max_retries=2)
        assert f2["status"] == "dead_letter"

        notif = Notification.query.filter_by(
            user_id=admin.id, event_type="background_task_dead_letter"
        ).first()
        assert notif is not None


def test_eager_vs_async_dispatch_beat_schedule_and_mocked_webhook_delivery(client, app):
    """Test Beat schedule, eager vs async dispatch, mocked webhook delivery, and health."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        assert "threat-intel-periodic-sync" in celery_app.conf.beat_schedule
        assert "scheduled-reports-dispatch" in celery_app.conf.beat_schedule
        assert "integrations-periodic-sync" in celery_app.conf.beat_schedule

        # Eager mode execution
        eager_res = dispatch_reliable_task(threat_intel_periodic_sync_task)
        assert eager_res["mode"] == "eager"
        assert eager_res["result"]["active_feeds_checked"] == 0

        # Non-eager async mode dispatches via .delay()
        app.config["CELERY_TASK_ALWAYS_EAGER"] = False
        mock_async = MagicMock(id="celery-async-123")
        with patch.object(threat_intel_periodic_sync_task, "delay", return_value=mock_async) as m:
            async_res = dispatch_reliable_task(threat_intel_periodic_sync_task)
            assert async_res["mode"] == "async"
            assert async_res["task_id"] == "celery-async-123"
            m.assert_called_once()
        app.config["CELERY_TASK_ALWAYS_EAGER"] = True

    eng_h = _auth_headers(client, "eng@cs.local")

    wh = client.post(
        "/api/v1/integrations/webhooks",
        headers=eng_h,
        json={
            "name": "PagerDuty Mock",
            "target_url": "https://events.example.com/v2/enqueue",
            "event_types": ["alert.created"],
        },
    )
    assert wh.status_code == 201
    wh_id = wh.get_json()["data"]["id"]

    mock_resp = MagicMock(status=202)
    mock_resp.__enter__ = MagicMock(return_value=mock_resp)
    mock_resp.__exit__ = MagicMock(return_value=False)
    with patch(
        "app.tasks.reliability_tasks.urllib.request.urlopen", return_value=mock_resp
    ) as post_mock:
        dlv = client.post(
            f"/api/v1/integrations/webhooks/{wh_id}/deliver",
            headers=eng_h,
            json={"delivery_id": "dlv-001", "event": {"alert_id": 10}},
        )
        assert dlv.status_code == 200
        assert dlv.get_json()["data"]["status"] == "completed"
        assert post_mock.called
        req_sent = post_mock.call_args.args[0]
        assert req_sent.get_header("X-cybershield-signature").startswith("sha256=")
        assert req_sent.get_header("X-cybershield-delivery") == "dlv-001"

    runs = client.get("/api/v1/integrations/tasks/runs", headers=eng_h)
    assert runs.status_code == 200
    assert len(runs.get_json()["data"]["items"]) >= 1

    health = client.get("/api/v1/integrations/workers/health", headers=eng_h)
    assert health.status_code == 200
    assert "beat_schedule" in health.get_json()["data"]
