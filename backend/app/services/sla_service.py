"""Elapsed-time SLA policy seeding, tracking, and breach evaluation."""

from datetime import datetime, timedelta, timezone
from typing import Any

from app.extensions import db
from app.models.soc import SlaPolicy, SlaTracking
from app.tasks.notification_tasks import dispatch_notification

DEFAULT_SLA_POLICIES = [
    {
        "name": "Priority 1 (Critical)",
        "priority": "p1",
        "response_minutes": 15,
        "resolution_minutes": 240,
    },
    {
        "name": "Priority 2 (High)",
        "priority": "p2",
        "response_minutes": 30,
        "resolution_minutes": 480,
    },
    {
        "name": "Priority 3 (Medium)",
        "priority": "p3",
        "response_minutes": 120,
        "resolution_minutes": 1440,
    },
    {
        "name": "Priority 4 (Low)",
        "priority": "p4",
        "response_minutes": 480,
        "resolution_minutes": 4320,
    },
]


def seed_default_sla_policies() -> None:
    """Insert default elapsed-time SLA policies if absent."""
    changed = False
    for pol in DEFAULT_SLA_POLICIES:
        if not SlaPolicy.query.filter_by(priority=pol["priority"]).first():
            db.session.add(SlaPolicy(is_elapsed_time_only=True, is_active=True, **pol))
            changed = True
    if changed:
        db.session.commit()


def create_sla_tracking(resource_type: str, resource_id: int, priority: str) -> SlaTracking:
    """Initialize elapsed-time SLA deadlines for an incident or case."""
    seed_default_sla_policies()
    policy = SlaPolicy.query.filter_by(priority=priority, is_active=True).first()
    if not policy:
        policy = SlaPolicy.query.order_by(SlaPolicy.id.asc()).first()

    now = datetime.now(timezone.utc)
    tracking = SlaTracking(
        policy_id=policy.id,
        resource_type=resource_type,
        resource_id=resource_id,
        priority=priority,
        response_due_at=now + timedelta(minutes=policy.response_minutes),
        resolution_due_at=now + timedelta(minutes=policy.resolution_minutes),
    )
    db.session.add(tracking)
    db.session.flush()
    return tracking


def _ensure_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def evaluate_sla_breach(tracking: SlaTracking, notify_user_id: int | None = None) -> SlaTracking:
    """Update elapsed-time SLA breach flags and optionally notify owner."""
    now = datetime.now(timezone.utc)
    changed = False

    if tracking.first_responded_at is None and now > _ensure_utc(tracking.response_due_at):
        if not tracking.is_response_breached:
            tracking.is_response_breached = True
            tracking.breached_at = tracking.breached_at or now
            changed = True

    if tracking.resolved_at is None and now > _ensure_utc(tracking.resolution_due_at):
        if not tracking.is_resolution_breached:
            tracking.is_resolution_breached = True
            tracking.breached_at = tracking.breached_at or now
            changed = True

    if changed:
        db.session.commit()
        if notify_user_id:
            dispatch_notification(
                user_id=notify_user_id,
                event_type="sla.breach",
                title=f"SLA Breach: {tracking.resource_type.title()} #{tracking.resource_id}",
                message=(
                    f"Elapsed-time SLA breached for {tracking.resource_type} "
                    f"#{tracking.resource_id} (priority {tracking.priority.upper()})."
                ),
                dedup_key=f"sla_breach:{tracking.resource_type}:{tracking.resource_id}",
                resource_type=tracking.resource_type,
                resource_id=tracking.resource_id,
            )
    return tracking


def serialize_sla_tracking(tracking: SlaTracking) -> dict[str, Any]:
    """Serialize SLA tracking with remaining seconds and overdue status."""
    now = datetime.now(timezone.utc)
    res_due = _ensure_utc(tracking.resolution_due_at)
    resp_due = _ensure_utc(tracking.response_due_at)
    remaining_sec = int((res_due - now).total_seconds()) if tracking.resolved_at is None else 0

    return {
        "id": tracking.id,
        "policy_id": tracking.policy_id,
        "resource_type": tracking.resource_type,
        "resource_id": tracking.resource_id,
        "priority": tracking.priority,
        "response_due_at": resp_due.isoformat(),
        "resolution_due_at": res_due.isoformat(),
        "first_responded_at": (
            tracking.first_responded_at.isoformat() if tracking.first_responded_at else None
        ),
        "resolved_at": tracking.resolved_at.isoformat() if tracking.resolved_at else None,
        "is_response_breached": tracking.is_response_breached,
        "is_resolution_breached": tracking.is_resolution_breached,
        "is_overdue": tracking.resolved_at is None and now > res_due,
        "remaining_seconds": remaining_sec,
        "is_elapsed_time_only": True,
    }
