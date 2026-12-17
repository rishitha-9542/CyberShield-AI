"""Reliable background task execution, exponential backoff, dead-lettering, and Beat tasks."""

import hashlib
import hmac
import json
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from flask import current_app

from app.extensions import celery_app, db
from app.models.background import BackgroundTaskRun
from app.models.integration import IntegrationConfig, WebhookSubscription
from app.models.reporting import ReportSchedule
from app.models.soc import Notification
from app.models.threat_intel import ThreatIntelFeed
from app.models.user import User
from app.services.integration_service import trigger_integration_sync
from app.services.reporting_service import execute_report_schedule
from app.services.threat_intel_service import validate_safe_feed_url
from app.utils.security import decrypt_mfa_secret


def compute_exponential_backoff(attempt: int, base_seconds: int = 5, max_seconds: int = 300) -> int:
    """Compute bounded exponential backoff delay in seconds."""
    return min(max_seconds, base_seconds * (2 ** max(0, attempt - 1)))


def _notify_integration_failure(task_name: str, error_message: str, run_id: int) -> None:
    """Create in-app notifications for admins/engineers when a task enters dead-letter."""
    users = User.query.filter_by(is_active=True).all()
    for usr in users:
        roles = set(usr.get_role_names())
        if roles & {"admin", "security_engineer"}:
            db.session.add(
                Notification(
                    user_id=usr.id,
                    event_type="background_task_dead_letter",
                    title=f"Background task dead-lettered: {task_name}",
                    message=error_message[:500],
                    resource_type="background_task",
                    resource_id=str(run_id),
                    dedup_key=f"dlq:{task_name}:{run_id}:{usr.id}",
                )
            )


def execute_with_idempotency(
    task_name: str,
    idempotency_key: str | None,
    fn: Callable[[], dict[str, Any]],
    max_retries: int = 3,
    payload_summary: dict[str, Any] | None = None,
    celery_task_id: str | None = None,
) -> dict[str, Any]:
    """Execute a callable with idempotency, retry backoff tracking, and dead-lettering."""
    if idempotency_key:
        existing = BackgroundTaskRun.query.filter_by(idempotency_key=idempotency_key).first()
        if existing and existing.status == "completed":
            return {"status": "skipped_duplicate", "run_id": existing.id}
        run = existing or BackgroundTaskRun(
            task_name=task_name,
            idempotency_key=idempotency_key,
            max_retries=max_retries,
            payload_summary=payload_summary or {},
        )
    else:
        run = BackgroundTaskRun(
            task_name=task_name,
            max_retries=max_retries,
            payload_summary=payload_summary or {},
        )

    if run.id is None:
        db.session.add(run)

    now = datetime.now(timezone.utc)
    run.celery_task_id = celery_task_id
    run.status = "running"
    run.attempts = (run.attempts or 0) + 1
    run.started_at = run.started_at or now
    db.session.commit()

    try:
        result = fn()
        run.status = "completed"
        run.completed_at = datetime.now(timezone.utc)
        run.error_message = None
        run.next_retry_at = None
        db.session.commit()
        return {"status": "completed", "run_id": run.id, "result": result}
    except Exception as exc:
        run.error_message = str(exc)[:1000]
        if run.attempts >= run.max_retries:
            run.status = "dead_letter"
            run.completed_at = datetime.now(timezone.utc)
            _notify_integration_failure(task_name, run.error_message, run.id)
        else:
            delay = compute_exponential_backoff(run.attempts)
            run.status = "retrying"
            run.next_retry_at = datetime.now(timezone.utc) + timedelta(seconds=delay)
        db.session.commit()
        return {
            "status": run.status,
            "run_id": run.id,
            "attempts": run.attempts,
            "error": run.error_message,
        }


def deliver_webhook_http(
    sub: WebhookSubscription,
    payload_dict: dict[str, Any],
    delivery_id: str,
    timeout_seconds: int = 10,
) -> dict[str, Any]:
    """Deliver an HMAC-SHA256 signed webhook over HTTP with SSRF re-validation and timeout."""
    ok, err = validate_safe_feed_url(sub.target_url)
    if not ok:
        raise ValueError(err or "Unsafe webhook target URL")

    secret = decrypt_mfa_secret(sub.encrypted_signing_secret)
    body = json.dumps(payload_dict, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()

    req = urllib.request.Request(
        sub.target_url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-CyberShield-Signature": sig,
            "X-CyberShield-Delivery": delivery_id,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:  # nosec B310
            status_code = getattr(resp, "status", 200)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Webhook endpoint returned HTTP {exc.code}") from exc
    if status_code >= 400:
        raise RuntimeError(f"Webhook endpoint returned HTTP {status_code}")
    return {"status_code": status_code, "delivery_id": delivery_id}


@celery_app.task(name="tasks.integrations_periodic_sync", soft_time_limit=120)
def integrations_periodic_sync_task() -> dict[str, Any]:
    """Periodic Celery Beat job to sync active integrations."""
    active = IntegrationConfig.query.filter_by(is_active=True).all()
    synced = 0
    for cfg in active:
        actor_id = cfg.created_by_id or 1
        usr = db.session.get(User, actor_id)
        if usr:
            trigger_integration_sync(cfg.id, usr)
            synced += 1
    return {"synced_integrations": synced}


@celery_app.task(name="tasks.dispatch_due_reports", soft_time_limit=120)
def dispatch_due_reports_task() -> dict[str, Any]:
    """Periodic Celery Beat job to execute active report schedules."""
    schedules = ReportSchedule.query.filter_by(is_active=True).all()
    executed = 0
    for sched in schedules:
        actor_id = sched.created_by_id or 1
        execute_report_schedule(sched.id, actor_id)
        executed += 1
    return {"executed_schedules": executed}


@celery_app.task(name="tasks.threat_intel_periodic_sync", soft_time_limit=120)
def threat_intel_periodic_sync_task() -> dict[str, Any]:
    """Periodic Celery Beat job checking active threat intelligence feeds."""
    feeds = ThreatIntelFeed.query.filter_by(is_enabled=True).count()
    return {"active_feeds_checked": feeds}


def dispatch_reliable_task(
    task_fn: Any,
    *args: Any,
    **kwargs: Any,
) -> dict[str, Any]:
    """Dispatch a Celery task eagerly in testing or asynchronously via broker in production."""
    if current_app.config.get("CELERY_TASK_ALWAYS_EAGER"):
        res = task_fn(*args, **kwargs)
        return {"mode": "eager", "result": res}
    async_res = task_fn.delay(*args, **kwargs)
    return {"mode": "async", "task_id": async_res.id, "status": "queued"}


def get_worker_health_status() -> dict[str, Any]:
    """Inspect Celery worker reachability, Beat schedule, and task run statistics."""
    worker_ping: list[dict[str, Any]] = []
    broker_reachable = False
    try:
        ping_res = celery_app.control.ping(timeout=0.5)
        if ping_res:
            broker_reachable = True
            worker_ping = ping_res
    except Exception:
        broker_reachable = False

    return {
        "broker_reachable": broker_reachable,
        "workers_responding": len(worker_ping),
        "beat_schedule": list((celery_app.conf.beat_schedule or {}).keys()),
        "task_runs": {
            "completed": BackgroundTaskRun.query.filter_by(status="completed").count(),
            "retrying": BackgroundTaskRun.query.filter_by(status="retrying").count(),
            "dead_letter": BackgroundTaskRun.query.filter_by(status="dead_letter").count(),
        },
    }
