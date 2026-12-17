"""Alert generation, deduplication, lifecycle management, and transparent risk scoring."""

import hashlib
from datetime import datetime, timezone
from typing import Any

from app.extensions import db
from app.models.detection import Alert, AlertHistory, AlertNote, DetectionRule, RiskAssessment
from app.models.logs import LogSource, SecurityEvent
from app.services.audit_service import record_audit_event

_SEVERITY_WEIGHTS = {
    "critical": 95.0,
    "high": 75.0,
    "medium": 50.0,
    "low": 25.0,
    "info": 10.0,
}

_SOURCE_TYPE_IMPORTANCE = {
    "authentication": 90.0,
    "network_security": 85.0,
    "windows_event": 80.0,
    "linux_system": 75.0,
    "application": 65.0,
}


def compute_risk_score(
    alert: Alert,
    source: LogSource | None,
    evidence_count: int,
) -> RiskAssessment:
    """
    Compute a transparent, explainable risk score (0-100) for an alert.

    Stores inputs and explanation. Never presents a score as proof of compromise.
    """
    sev_weight = _SEVERITY_WEIGHTS.get(alert.severity, 30.0)
    conf_weight = float(max(0, min(100, alert.confidence)))
    asset_weight = _SOURCE_TYPE_IMPORTANCE.get(source.source_type if source else "", 60.0)
    evidence_factor = min(100.0, 40.0 + (evidence_count * 10.0) + (min(alert.hit_count, 10) * 4.0))

    raw_score = (
        (sev_weight * 0.40)
        + (conf_weight * 0.25)
        + (asset_weight * 0.20)
        + (evidence_factor * 0.15)
    )
    score = round(min(100.0, max(0.0, raw_score)), 2)

    if score >= 80.0:
        risk_level = "critical"
    elif score >= 60.0:
        risk_level = "high"
    elif score >= 35.0:
        risk_level = "medium"
    else:
        risk_level = "low"

    inputs = {
        "severity": alert.severity,
        "confidence": alert.confidence,
        "source_type": source.source_type if source else "unknown",
        "hit_count": alert.hit_count,
        "evidence_count": evidence_count,
    }
    explanation = (
        f"Score {score}/100 ({risk_level}) derived from severity={alert.severity} ({sev_weight}), "
        f"confidence={alert.confidence}% ({conf_weight}), "
        f"asset_importance={inputs['source_type']} ({asset_weight}), "
        f"and evidence_factor={evidence_factor:.1f}. "
        "Note: This score is a triage indicator and not proof of compromise."
    )

    existing = RiskAssessment.query.filter_by(alert_id=alert.id).first()
    if existing:
        existing.score = score
        existing.risk_level = risk_level
        existing.event_severity_weight = sev_weight
        existing.confidence_weight = conf_weight
        existing.asset_importance_weight = asset_weight
        existing.evidence_factor = evidence_factor
        existing.inputs_json = inputs
        existing.explanation = explanation
        existing.assessed_at = datetime.now(timezone.utc)
        return existing

    assessment = RiskAssessment(
        alert_id=alert.id,
        source_id=alert.source_id,
        score=score,
        risk_level=risk_level,
        event_severity_weight=sev_weight,
        confidence_weight=conf_weight,
        asset_importance_weight=asset_weight,
        evidence_factor=evidence_factor,
        inputs_json=inputs,
        explanation=explanation,
    )
    db.session.add(assessment)
    return assessment


def _alert_fingerprint(rule_id: int, source_id: int, group_key: str) -> str:
    payload = f"{rule_id}:{source_id}:{group_key}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def create_or_update_alert_from_detection(
    rule: DetectionRule,
    primary_event: SecurityEvent,
    related_event_ids: list[int],
    evidence: dict[str, Any],
    group_key: str,
) -> Alert:
    """Create a new alert or deduplicate into an active open alert with the same fingerprint."""
    fingerprint = _alert_fingerprint(rule.id, primary_event.source_id, group_key)
    now = datetime.now(timezone.utc)

    active_alert = (
        Alert.query.filter(
            Alert.fingerprint == fingerprint,
            Alert.status.in_(["new", "acknowledged", "investigating"]),
        )
        .order_by(Alert.id.desc())
        .first()
    )

    source = db.session.get(LogSource, primary_event.source_id)

    if active_alert:
        active_alert.hit_count += 1
        active_alert.last_seen_at = now
        merged_ids = sorted(set((active_alert.related_event_ids or []) + related_event_ids))
        active_alert.related_event_ids = merged_ids[-100:]
        active_alert.evidence_json = evidence
        db.session.add(
            AlertHistory(
                alert_id=active_alert.id,
                action="deduplicated",
                from_status=active_alert.status,
                to_status=active_alert.status,
                details_json={"hit_count": active_alert.hit_count, "event_id": primary_event.id},
            )
        )
        compute_risk_score(active_alert, source, len(merged_ids))
        db.session.flush()
        return active_alert

    alert = Alert(
        fingerprint=fingerprint,
        title=f"{rule.name}: {primary_event.event_action}",
        description=rule.description,
        severity=rule.severity,
        status="new",
        confidence=rule.confidence,
        category=rule.category,
        rule_id=rule.id,
        source_id=primary_event.source_id,
        primary_event_id=primary_event.id,
        hit_count=1,
        related_event_ids=related_event_ids[:100],
        evidence_json=evidence,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.session.add(alert)
    db.session.flush()

    db.session.add(
        AlertHistory(
            alert_id=alert.id,
            action="created",
            from_status=None,
            to_status="new",
            details_json={"rule_id": rule.id, "primary_event_id": primary_event.id},
        )
    )
    compute_risk_score(alert, source, len(related_event_ids))
    db.session.flush()
    return alert


def transition_alert_status(
    alert: Alert,
    new_status: str,
    actor_id: int,
    actor_email: str,
    resolution_notes: str | None = None,
) -> Alert:
    """Update alert lifecycle state, record history, and write audit log."""
    old_status = alert.status
    alert.status = new_status
    if resolution_notes is not None:
        alert.resolution_notes = resolution_notes.strip()
    if new_status in ("resolved", "false_positive"):
        alert.resolved_at = datetime.now(timezone.utc)
    else:
        alert.resolved_at = None

    db.session.add(
        AlertHistory(
            alert_id=alert.id,
            actor_id=actor_id,
            actor_email=actor_email,
            action="status_changed",
            from_status=old_status,
            to_status=new_status,
            details_json={"resolution_notes": alert.resolution_notes} if resolution_notes else {},
        )
    )
    db.session.commit()

    record_audit_event(
        event_type="alert.status_changed",
        outcome="success",
        actor_id=actor_id,
        actor_email=actor_email,
        resource_type="alert",
        resource_id=alert.id,
        details={"from_status": old_status, "to_status": new_status},
    )
    return alert


def assign_alert(
    alert: Alert,
    assignee_id: int | None,
    actor_id: int,
    actor_email: str,
) -> Alert:
    """Assign or unassign an alert and record history + audit log."""
    prev_assignee = alert.assigned_to
    alert.assigned_to = assignee_id
    db.session.add(
        AlertHistory(
            alert_id=alert.id,
            actor_id=actor_id,
            actor_email=actor_email,
            action="assigned",
            from_status=alert.status,
            to_status=alert.status,
            details_json={"previous_assignee": prev_assignee, "assigned_to": assignee_id},
        )
    )
    db.session.commit()

    record_audit_event(
        event_type="alert.assigned",
        outcome="success",
        actor_id=actor_id,
        actor_email=actor_email,
        resource_type="alert",
        resource_id=alert.id,
        details={"assigned_to": assignee_id},
    )
    return alert


def add_alert_note(
    alert: Alert,
    content: str,
    author_id: int,
    author_email: str,
) -> AlertNote:
    """Attach an analyst note to an alert and log it in history."""
    note = AlertNote(
        alert_id=alert.id,
        author_id=author_id,
        author_email=author_email,
        content=content.strip(),
    )
    db.session.add(note)
    db.session.add(
        AlertHistory(
            alert_id=alert.id,
            actor_id=author_id,
            actor_email=author_email,
            action="note_added",
            from_status=alert.status,
            to_status=alert.status,
            details_json={"note_length": len(content.strip())},
        )
    )
    db.session.commit()

    record_audit_event(
        event_type="alert.note_added",
        outcome="success",
        actor_id=author_id,
        actor_email=author_email,
        resource_type="alert",
        resource_id=alert.id,
    )
    return note


def serialize_alert(alert: Alert) -> dict[str, Any]:
    """Serialize an Alert with its risk assessment summary."""
    risk = alert.risk_assessment
    return {
        "id": alert.id,
        "alert_uuid": alert.alert_uuid,
        "fingerprint": alert.fingerprint,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "status": alert.status,
        "confidence": alert.confidence,
        "category": alert.category,
        "rule_id": alert.rule_id,
        "source_id": alert.source_id,
        "primary_event_id": alert.primary_event_id,
        "assigned_to": alert.assigned_to,
        "hit_count": alert.hit_count,
        "related_event_ids": alert.related_event_ids or [],
        "evidence_json": alert.evidence_json or {},
        "resolution_notes": alert.resolution_notes,
        "first_seen_at": alert.first_seen_at.isoformat() if alert.first_seen_at else None,
        "last_seen_at": alert.last_seen_at.isoformat() if alert.last_seen_at else None,
        "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
        "risk_score": risk.score if risk else None,
        "risk_level": risk.risk_level if risk else None,
        "risk_explanation": risk.explanation if risk else None,
    }
