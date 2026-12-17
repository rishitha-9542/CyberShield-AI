"""SOC Operations service for incidents, investigations, cases, and dashboard metrics."""

from datetime import datetime, timezone
import uuid
from typing import Any

from sqlalchemy import func

from app.extensions import db
from app.models.detection import Alert
from app.models.logs import LogSource
from app.models.soc import (
    CaseIncident,
    IncidentActivity,
    IncidentAlert,
    IncidentAssignmentHistory,
    Investigation,
    SecurityCase,
    SecurityIncident,
    SlaTracking,
)
from app.models.user import User
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import get_accessible_source_ids, user_can_access_source
from app.services.sla_service import create_sla_tracking, evaluate_sla_breach
from app.tasks.notification_tasks import dispatch_notification


def _gen_ref(prefix: str) -> str:
    year = datetime.now(timezone.utc).year
    short = uuid.uuid4().hex[:6].upper()
    return f"{prefix}-{year}-{short}"


def user_can_access_incident(user: User, incident: SecurityIncident) -> bool:
    """Enforce admin, creator/assignee ownership, and source-level RBAC on an incident."""
    roles = set(user.get_role_names())
    if "admin" in roles:
        return True
    if incident.created_by == user.id or incident.assigned_to == user.id:
        return True
    if incident.source_id is not None:
        source = db.session.get(LogSource, incident.source_id)
        if source:
            return user_can_access_source(user, source, require_write=False)
    return "security_analyst" in roles or "security_engineer" in roles


def user_can_access_case(user: User, case_obj: SecurityCase) -> bool:
    """Enforce admin, owner/collaborator, and analyst role access on a case."""
    roles = set(user.get_role_names())
    if "admin" in roles:
        return True
    if case_obj.owner_id == user.id or case_obj.created_by == user.id:
        return True
    if user.id in (case_obj.collaborator_ids or []):
        return True
    return "security_analyst" in roles or "security_engineer" in roles


def serialize_incident(inc: SecurityIncident) -> dict[str, Any]:
    """Serialize a SecurityIncident with linked alert IDs and duration."""
    linked_alerts = [ia.alert_id for ia in IncidentAlert.query.filter_by(incident_id=inc.id).all()]
    end_dt = inc.closed_at or inc.resolved_at or datetime.now(timezone.utc)
    start_dt = (
        inc.created_at if inc.created_at.tzinfo else inc.created_at.replace(tzinfo=timezone.utc)
    )
    end_utc = end_dt if end_dt.tzinfo else end_dt.replace(tzinfo=timezone.utc)
    duration_minutes = max(0, int((end_utc - start_dt).total_seconds() // 60))

    return {
        "id": inc.id,
        "incident_ref": inc.incident_ref,
        "title": inc.title,
        "description": inc.description,
        "category": inc.category,
        "classification": inc.classification,
        "severity": inc.severity,
        "priority": inc.priority,
        "risk_level": inc.risk_level,
        "status": inc.status,
        "source_id": inc.source_id,
        "assigned_to": inc.assigned_to,
        "created_by": inc.created_by,
        "root_cause": inc.root_cause,
        "resolution_summary": inc.resolution_summary,
        "evidence_summary": inc.evidence_summary or {},
        "associated_assets": inc.associated_assets or [],
        "linked_alert_ids": linked_alerts,
        "duration_minutes": duration_minutes,
        "created_at": inc.created_at.isoformat() if inc.created_at else None,
        "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
        "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
        "closed_at": inc.closed_at.isoformat() if inc.closed_at else None,
    }


def create_incident(
    data: dict[str, Any], actor: User
) -> tuple[SecurityIncident | None, tuple[str, str, int] | None]:
    """Create a security incident, preventing duplicate creation for already-linked alerts."""
    alert_ids = list(dict.fromkeys(data.get("alert_ids") or []))
    alerts: list[Alert] = []
    inferred_source_id = data.get("source_id")

    for aid in alert_ids:
        alert = db.session.get(Alert, aid)
        if not alert:
            return None, ("NOT_FOUND", f"Alert {aid} not found", 404)
        source = db.session.get(LogSource, alert.source_id)
        if not source or not user_can_access_source(actor, source, require_write=False):
            return None, ("FORBIDDEN", f"Not authorized for alert {aid}", 403)
        existing_link = (
            db.session.query(IncidentAlert)
            .join(SecurityIncident, SecurityIncident.id == IncidentAlert.incident_id)
            .filter(
                IncidentAlert.alert_id == aid,
                SecurityIncident.status.notin_(["resolved", "closed"]),
            )
            .first()
        )
        if existing_link:
            return (
                None,
                (
                    "DUPLICATE_INCIDENT",
                    f"Alert {aid} is already linked to active incident "
                    f"#{existing_link.incident_id}",
                    409,
                ),
            )
        alerts.append(alert)
        if inferred_source_id is None:
            inferred_source_id = alert.source_id

    if inferred_source_id is not None:
        src = db.session.get(LogSource, inferred_source_id)
        if not src:
            return None, ("NOT_FOUND", "Log source not found", 404)
        if not user_can_access_source(actor, src, require_write=False):
            return None, ("FORBIDDEN", "Not authorized for the specified log source", 403)

    assignee_id = data.get("assigned_to")
    if assignee_id is not None:
        assignee = db.session.get(User, assignee_id)
        if not assignee or not assignee.is_active:
            return None, ("BAD_REQUEST", "Assigned user not found or inactive", 400)

    incident = SecurityIncident(
        incident_ref=_gen_ref("INC"),
        title=data["title"].strip(),
        description=data.get("description", "").strip(),
        category=data.get("category", "security_incident").strip(),
        classification=data.get("classification", "suspicious_activity").strip(),
        severity=data.get("severity", "medium"),
        priority=data.get("priority", "p3"),
        risk_level=data.get("risk_level", "medium"),
        status="new",
        source_id=inferred_source_id,
        assigned_to=assignee_id,
        created_by=actor.id,
        associated_assets=data.get("associated_assets", []),
        evidence_summary=data.get("evidence_summary", {}),
    )
    db.session.add(incident)
    db.session.flush()

    for alert in alerts:
        db.session.add(
            IncidentAlert(incident_id=incident.id, alert_id=alert.id, linked_by=actor.id)
        )

    db.session.add(
        IncidentActivity(
            incident_id=incident.id,
            actor_id=actor.id,
            actor_email=actor.email,
            activity_type="created",
            to_status="new",
            details_json={"alert_ids": alert_ids, "priority": incident.priority},
        )
    )
    if assignee_id is not None:
        db.session.add(
            IncidentAssignmentHistory(
                incident_id=incident.id,
                previous_assignee_id=None,
                new_assignee_id=assignee_id,
                assigned_by_id=actor.id,
                assigned_by_email=actor.email,
            )
        )

    create_sla_tracking("incident", incident.id, incident.priority)
    db.session.commit()

    record_audit_event(
        event_type="incident.created",
        outcome="success",
        actor_id=actor.id,
        actor_email=actor.email,
        resource_type="security_incident",
        resource_id=incident.id,
        details={"incident_ref": incident.incident_ref, "severity": incident.severity},
    )

    if assignee_id is not None:
        dispatch_notification(
            user_id=assignee_id,
            event_type="incident.assigned",
            title=f"Assigned Incident {incident.incident_ref}",
            message=f"You have been assigned incident '{incident.title}' ({incident.severity}).",
            dedup_key=f"inc_assign:{incident.id}:{assignee_id}",
            resource_type="incident",
            resource_id=incident.id,
        )
    elif incident.severity in ("critical", "high"):
        dispatch_notification(
            user_id=actor.id,
            event_type=f"incident.{incident.severity}",
            title=f"{incident.severity.title()} Incident {incident.incident_ref}",
            message=f"New {incident.severity} incident created: {incident.title}.",
            dedup_key=f"inc_sev:{incident.id}",
            resource_type="incident",
            resource_id=incident.id,
        )

    return incident, None


def transition_incident_status(
    incident: SecurityIncident,
    new_status: str,
    actor: User,
    root_cause: str | None = None,
    resolution_summary: str | None = None,
) -> SecurityIncident:
    """Transition incident lifecycle status, update SLA, and notify."""
    old_status = incident.status
    now = datetime.now(timezone.utc)
    incident.status = new_status
    if root_cause is not None:
        incident.root_cause = root_cause.strip()
    if resolution_summary is not None:
        incident.resolution_summary = resolution_summary.strip()

    tracking = SlaTracking.query.filter_by(
        resource_type="incident", resource_id=incident.id
    ).first()
    if tracking and tracking.first_responded_at is None and new_status != "new":
        tracking.first_responded_at = now

    if new_status == "resolved":
        incident.resolved_at = now
        if tracking:
            tracking.resolved_at = now
    elif new_status == "closed":
        incident.closed_at = now
        incident.resolved_at = incident.resolved_at or now
        if tracking:
            tracking.resolved_at = tracking.resolved_at or now
    elif new_status == "reopened":
        incident.resolved_at = None
        incident.closed_at = None
        if tracking:
            tracking.resolved_at = None

    db.session.add(
        IncidentActivity(
            incident_id=incident.id,
            actor_id=actor.id,
            actor_email=actor.email,
            activity_type="status_changed",
            from_status=old_status,
            to_status=new_status,
            details_json=(
                {"resolution_summary": incident.resolution_summary} if resolution_summary else {}
            ),
        )
    )
    db.session.commit()

    record_audit_event(
        event_type="incident.status_changed",
        outcome="success",
        actor_id=actor.id,
        actor_email=actor.email,
        resource_type="security_incident",
        resource_id=incident.id,
        details={"from_status": old_status, "to_status": new_status},
    )

    if incident.assigned_to:
        ev_type = (
            "incident.resolved"
            if new_status == "resolved"
            else ("incident.reopened" if new_status == "reopened" else "incident.status_changed")
        )
        dispatch_notification(
            user_id=incident.assigned_to,
            event_type=ev_type,
            title=f"Incident {incident.incident_ref} → {new_status}",
            message=f"Incident '{incident.title}' transitioned from {old_status} to {new_status}.",
            dedup_key=f"inc_status:{incident.id}:{old_status}:{new_status}:{int(now.timestamp())}",
            resource_type="incident",
            resource_id=incident.id,
        )
    return incident


def serialize_investigation(inv: Investigation) -> dict[str, Any]:
    """Serialize an Investigation workspace."""
    return {
        "id": inv.id,
        "investigation_ref": inv.investigation_ref,
        "incident_id": inv.incident_id,
        "title": inv.title,
        "objective": inv.objective,
        "hypothesis": inv.hypothesis,
        "status": inv.status,
        "assigned_to": inv.assigned_to,
        "conclusion": inv.conclusion,
        "created_by": inv.created_by,
        "created_at": inv.created_at.isoformat() if inv.created_at else None,
        "updated_at": inv.updated_at.isoformat() if inv.updated_at else None,
    }


def serialize_case(case_obj: SecurityCase) -> dict[str, Any]:
    """Serialize a SecurityCase with linked incident IDs and SLA state."""
    linked_incidents = [
        ci.incident_id for ci in CaseIncident.query.filter_by(case_id=case_obj.id).all()
    ]
    tracking = SlaTracking.query.filter_by(resource_type="case", resource_id=case_obj.id).first()
    if tracking:
        evaluate_sla_breach(tracking, notify_user_id=case_obj.owner_id)

    return {
        "id": case_obj.id,
        "case_ref": case_obj.case_ref,
        "title": case_obj.title,
        "description": case_obj.description,
        "category": case_obj.category,
        "severity": case_obj.severity,
        "priority": case_obj.priority,
        "status": case_obj.status,
        "owner_id": case_obj.owner_id,
        "collaborator_ids": case_obj.collaborator_ids or [],
        "linked_incident_ids": linked_incidents,
        "due_at": case_obj.due_at.isoformat() if case_obj.due_at else None,
        "closure_reason": case_obj.closure_reason,
        "final_summary": case_obj.final_summary,
        "sla_breached": bool(
            tracking and (tracking.is_response_breached or tracking.is_resolution_breached)
        ),
        "created_at": case_obj.created_at.isoformat() if case_obj.created_at else None,
        "closed_at": case_obj.closed_at.isoformat() if case_obj.closed_at else None,
    }


def get_soc_operations_overview(user: User) -> dict[str, Any]:
    """Compute real-time SOC operations dashboard metrics scoped to user access."""
    accessible_sources = get_accessible_source_ids(user)
    inc_q = SecurityIncident.query
    if accessible_sources is not None:
        inc_q = inc_q.filter(
            (SecurityIncident.source_id.in_(accessible_sources))
            | (SecurityIncident.source_id.is_(None))
        )

    incidents = inc_q.all()
    open_statuses = {
        "new",
        "triage",
        "investigating",
        "containment",
        "eradication",
        "recovery",
        "reopened",
    }
    open_incidents = sum(1 for i in incidents if i.status in open_statuses)
    crit_high_incidents = sum(
        1 for i in incidents if i.severity in ("critical", "high") and i.status in open_statuses
    )

    by_status: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for inc in incidents:
        by_status[inc.status] = by_status.get(inc.status, 0) + 1
        by_severity[inc.severity] = by_severity.get(inc.severity, 0) + 1

    active_investigations = (
        db.session.query(func.count(Investigation.id))
        .filter(Investigation.status.in_(["open", "active"]))
        .scalar()
        or 0
    )
    open_cases = (
        db.session.query(func.count(SecurityCase.id))
        .filter(SecurityCase.status.in_(["open", "in_progress", "pending"]))
        .scalar()
        or 0
    )
    sla_breaches = (
        db.session.query(func.count(SlaTracking.id))
        .filter(
            (SlaTracking.is_response_breached.is_(True))
            | (SlaTracking.is_resolution_breached.is_(True))
        )
        .scalar()
        or 0
    )
    recent_activities = IncidentActivity.query.order_by(IncidentActivity.id.desc()).limit(10).all()

    return {
        "open_incidents": open_incidents,
        "total_incidents": len(incidents),
        "critical_high_incidents": crit_high_incidents,
        "incidents_by_status": by_status,
        "incidents_by_severity": by_severity,
        "active_investigations": active_investigations,
        "open_cases": open_cases,
        "sla_breaches": sla_breaches,
        "recent_activity": [
            {
                "id": act.id,
                "incident_id": act.incident_id,
                "actor_email": act.actor_email,
                "activity_type": act.activity_type,
                "from_status": act.from_status,
                "to_status": act.to_status,
                "created_at": act.created_at.isoformat() if act.created_at else None,
            }
            for act in recent_activities
        ],
    }
