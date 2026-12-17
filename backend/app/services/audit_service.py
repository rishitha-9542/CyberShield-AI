"""Security audit logging service."""

from typing import Any
from flask import request

from app.extensions import db
from app.models.audit import AuditLog

_SENSITIVE_KEYS = {"password", "current_password", "new_password", "token", "secret", "totp_code"}


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Strip any sensitive keys before writing to audit_logs."""
    if not details:
        return {}
    return {k: ("[REDACTED]" if k.lower() in _SENSITIVE_KEYS else v) for k, v in details.items()}


def record_audit_event(
    event_type: str,
    outcome: str = "success",
    actor_id: int | None = None,
    actor_email: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Persist an immutable security audit log entry."""
    actor_ip = None
    user_agent = None
    try:
        actor_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
        if actor_ip and "," in actor_ip:
            actor_ip = actor_ip.split(",")[0].strip()
        user_agent = (request.headers.get("User-Agent") or "")[:255]
    except RuntimeError:
        pass

    entry = AuditLog(
        actor_id=actor_id,
        actor_email=actor_email,
        actor_ip=actor_ip,
        user_agent=user_agent,
        event_type=event_type,
        outcome=outcome,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        details_json=_sanitize_details(details),
    )
    db.session.add(entry)
    db.session.commit()
    return entry
