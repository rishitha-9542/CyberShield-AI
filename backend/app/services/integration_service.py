"""Service layer for enterprise integrations, encrypted credentials, SSRF checks, and webhooks."""

import hashlib
import hmac
import secrets
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import or_

from app.extensions import db
from app.models.compliance import ComplianceFramework, ComplianceGap
from app.models.integration import (
    IntegrationConfig,
    IntegrationExecution,
    WebhookDeliveryNonce,
    WebhookSubscription,
)
from app.models.logs import LogSource
from app.models.remediation import AssetRiskProfile, RemediationTask
from app.models.reporting import EnterpriseReport
from app.models.vulnerability import Vulnerability
from app.services.audit_service import record_audit_event
from app.services.compliance_service import calculate_framework_score
from app.services.ingestion_service import (
    get_accessible_source_ids,
    redact_config_secrets,
    user_can_access_source,
)
from app.services.threat_intel_service import validate_safe_feed_url
from app.utils.security import decrypt_mfa_secret, encrypt_mfa_secret

VALID_INTEGRATION_TYPES = {
    "siem_export",
    "ticketing",
    "notification_webhook",
    "vuln_scanner",
    "identity_provider",
}


def _validate_url(url: str) -> str:
    cleaned = str(url or "").strip()
    ok, err = validate_safe_feed_url(cleaned)
    if not ok:
        raise ValueError(err or "Invalid or unsafe URL")
    return cleaned


def _ensure_source_access(user: Any, source_id: int) -> None:
    source = db.session.get(LogSource, source_id)
    if not source:
        raise ValueError("Referenced log source not found")
    if not user_can_access_source(user, source):
        raise PermissionError("Not authorized to access the specified log source")


def _scope_query(query: Any, model: Any, user: Any) -> Any:
    if "admin" in user.get_role_names():
        return query
    accessible = get_accessible_source_ids(user)
    if accessible:
        return query.filter(or_(model.source_id.is_(None), model.source_id.in_(accessible)))
    return query.filter(model.source_id.is_(None))


def serialize_integration(
    cfg: IntegrationConfig, include_executions: bool = False
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": cfg.id,
        "name": cfg.name,
        "integration_type": cfg.integration_type,
        "endpoint_url": cfg.endpoint_url,
        "has_credentials": bool(cfg.encrypted_credentials),
        "config_json": redact_config_secrets(cfg.config_json or {}),
        "is_active": cfg.is_active,
        "health_status": cfg.health_status,
        "retry_count": cfg.retry_count,
        "last_synced_at": cfg.last_synced_at.isoformat() if cfg.last_synced_at else None,
        "last_error": cfg.last_error,
        "source_id": cfg.source_id,
        "created_at": cfg.created_at.isoformat() if cfg.created_at else None,
    }
    if include_executions:
        data["executions"] = [
            {
                "id": e.id,
                "status": e.status,
                "attempt_number": e.attempt_number,
                "response_code": e.response_code,
                "error_message": e.error_message,
                "executed_at": e.executed_at.isoformat() if e.executed_at else None,
            }
            for e in (cfg.executions or [])[-10:]
        ]
    return data


def create_integration(payload: dict[str, Any], user: Any) -> IntegrationConfig:
    name = str(payload.get("name") or "").strip()
    if not name:
        raise ValueError("name is required")
    if IntegrationConfig.query.filter_by(name=name).first():
        raise ValueError(f"Integration {name} already exists")

    i_type = str(payload.get("integration_type") or "").strip().lower()
    if i_type not in VALID_INTEGRATION_TYPES:
        raise ValueError(f"integration_type must be one of {sorted(VALID_INTEGRATION_TYPES)}")

    endpoint_url = _validate_url(str(payload.get("endpoint_url") or ""))
    source_id = payload.get("source_id")
    if source_id is not None:
        source_id = int(source_id)
        _ensure_source_access(user, source_id)

    raw_creds = payload.get("credentials")
    encrypted_creds = encrypt_mfa_secret(str(raw_creds)) if raw_creds else None

    cfg = IntegrationConfig(
        name=name[:120],
        integration_type=i_type,
        endpoint_url=endpoint_url[:512],
        encrypted_credentials=encrypted_creds,
        config_json=payload.get("config_json") or {},
        is_active=bool(payload.get("is_active", True)),
        health_status="healthy",
        source_id=source_id,
        created_by_id=user.id,
    )
    db.session.add(cfg)
    db.session.commit()

    record_audit_event(
        event_type="integration.created",
        actor_id=user.id,
        resource_type="integration_config",
        resource_id=str(cfg.id),
        details={"name": cfg.name, "integration_type": i_type},
    )
    return cfg


def list_integrations(user: Any) -> list[dict[str, Any]]:
    query = _scope_query(IntegrationConfig.query, IntegrationConfig, user)
    return [
        serialize_integration(c, include_executions=True)
        for c in query.order_by(IntegrationConfig.id.desc()).all()
    ]


def trigger_integration_sync(
    integration_id: int, user: Any, simulate_failure: bool = False
) -> IntegrationExecution:
    cfg = db.session.get(IntegrationConfig, integration_id)
    if not cfg:
        raise LookupError("Integration not found")
    if cfg.source_id is not None:
        _ensure_source_access(user, cfg.source_id)

    attempt = (cfg.retry_count or 0) + 1
    now = datetime.now(timezone.utc)
    if simulate_failure:
        cfg.retry_count = attempt
        cfg.health_status = "degraded" if attempt < 3 else "error"
        cfg.last_error = "Upstream endpoint timeout during sync"
        exe = IntegrationExecution(
            integration_id=cfg.id,
            status="retrying" if attempt < 3 else "failed",
            attempt_number=attempt,
            response_code=504,
            error_message=cfg.last_error,
            executed_at=now,
        )
    else:
        cfg.retry_count = 0
        cfg.health_status = "healthy"
        cfg.last_error = None
        cfg.last_synced_at = now
        exe = IntegrationExecution(
            integration_id=cfg.id,
            status="success",
            attempt_number=attempt,
            response_code=200,
            executed_at=now,
        )

    db.session.add(exe)
    db.session.commit()
    return exe


def create_webhook_subscription(
    payload: dict[str, Any], user: Any
) -> tuple[WebhookSubscription, str]:
    name = str(payload.get("name") or "").strip()
    if not name:
        raise ValueError("name is required")
    target_url = _validate_url(str(payload.get("target_url") or ""))
    event_types = payload.get("event_types") or ["alert.created", "incident.created"]
    if not isinstance(event_types, list) or not event_types:
        raise ValueError("event_types must be a non-empty list")

    source_id = payload.get("source_id")
    if source_id is not None:
        source_id = int(source_id)
        _ensure_source_access(user, source_id)

    raw_secret = secrets.token_hex(32)
    sub = WebhookSubscription(
        name=name[:120],
        target_url=target_url[:512],
        event_types=[str(e) for e in event_types],
        encrypted_signing_secret=encrypt_mfa_secret(raw_secret),
        source_id=source_id,
        created_by_id=user.id,
    )
    db.session.add(sub)
    db.session.commit()

    record_audit_event(
        event_type="webhook.created",
        actor_id=user.id,
        resource_type="webhook_subscription",
        resource_id=str(sub.id),
        details={"name": sub.name},
    )
    return sub, raw_secret


def list_webhooks(user: Any) -> list[dict[str, Any]]:
    query = _scope_query(WebhookSubscription.query, WebhookSubscription, user)
    return [
        {
            "id": w.id,
            "name": w.name,
            "target_url": w.target_url,
            "event_types": w.event_types,
            "is_active": w.is_active,
            "source_id": w.source_id,
            "created_at": w.created_at.isoformat() if w.created_at else None,
        }
        for w in query.order_by(WebhookSubscription.id.desc()).all()
    ]


def verify_and_ingest_webhook(
    sub_id: int, raw_body: bytes, signature_header: str, delivery_id: str
) -> dict[str, Any]:
    """Verify HMAC-SHA256 webhook signature and prevent duplicate/replay deliveries."""
    sub = db.session.get(WebhookSubscription, sub_id)
    if not sub or not sub.is_active:
        raise LookupError("Active webhook subscription not found")
    if not delivery_id or not signature_header:
        raise ValueError("X-CyberShield-Delivery and X-CyberShield-Signature headers are required")

    secret = decrypt_mfa_secret(sub.encrypted_signing_secret)
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_header.strip()):
        raise PermissionError("Invalid webhook HMAC signature")

    existing = WebhookDeliveryNonce.query.filter_by(
        subscription_id=sub.id, delivery_id=delivery_id[:128]
    ).first()
    if existing:
        raise FileExistsError("Duplicate webhook delivery_id ignored")

    db.session.add(WebhookDeliveryNonce(subscription_id=sub.id, delivery_id=delivery_id[:128]))
    db.session.commit()
    return {"subscription_id": sub.id, "delivery_id": delivery_id, "status": "accepted"}


def get_enterprise_dashboard(user: Any) -> dict[str, Any]:
    """Aggregate real-DB Phase 7 KPIs for the Enterprise Operations dashboard."""
    vulns = _scope_query(Vulnerability.query, Vulnerability, user).all()
    tasks = _scope_query(RemediationTask.query, RemediationTask, user).all()
    profiles = _scope_query(AssetRiskProfile.query, AssetRiskProfile, user).all()
    reports = _scope_query(EnterpriseReport.query, EnterpriseReport, user).count()
    integrations = _scope_query(IntegrationConfig.query, IntegrationConfig, user).all()
    fws = ComplianceFramework.query.filter_by(is_active=True).all()

    now = datetime.now(timezone.utc)
    overdue_tasks = sum(
        1
        for t in tasks
        if t.due_date
        and (t.due_date if t.due_date.tzinfo else t.due_date.replace(tzinfo=timezone.utc)) < now
        and t.status not in {"verified_closed", "risk_accepted", "rejected"}
    )
    return {
        "vulnerabilities": {
            "total": len(vulns),
            "open": sum(1 for v in vulns if v.status == "open"),
            "critical_high": sum(1 for v in vulns if v.severity in {"critical", "high"}),
        },
        "remediation": {
            "total_tasks": len(tasks),
            "verified_closed": sum(1 for t in tasks if t.status == "verified_closed"),
            "overdue_tasks": overdue_tasks,
        },
        "asset_risk": {
            "tracked_assets": len(profiles),
            "average_risk_score": (
                round(sum(p.risk_score for p in profiles) / len(profiles), 2) if profiles else 0.0
            ),
            "high_critical_assets": sum(
                1 for p in profiles if p.risk_level in {"critical", "high"}
            ),
        },
        "compliance": {
            "frameworks": [calculate_framework_score(fw, user) for fw in fws],
            "open_gaps": ComplianceGap.query.filter_by(status="open").count(),
        },
        "reporting": {"total_reports": reports},
        "integrations": {
            "total": len(integrations),
            "healthy": sum(1 for i in integrations if i.health_status == "healthy"),
        },
    }
