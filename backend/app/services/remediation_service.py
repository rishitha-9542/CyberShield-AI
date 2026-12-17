"""Service layer for remediation workflows, risk acceptances, and asset risk profiles."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import or_

from app.extensions import db
from app.models.detection import Alert
from app.models.logs import LogSource, SecurityEvent
from app.models.ml import AnomalyDetectionResult
from app.models.remediation import (
    AssetRiskProfile,
    RemediationHistory,
    RemediationTask,
    RiskAcceptance,
)
from app.models.soc import SecurityIncident
from app.models.threat_intel import ThreatIndicatorMatch
from app.models.vulnerability import Vulnerability, VulnerabilityAsset
from app.schemas.vulnerability import parse_optional_datetime
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import get_accessible_source_ids, user_can_access_source

VALID_PRIORITIES = {"critical", "high", "medium", "low"}
VALID_TASK_STATUSES = {
    "open",
    "in_progress",
    "pending_verification",
    "verified_closed",
    "rejected",
    "risk_accepted",
}
VALID_CRITICALITIES = {"critical", "high", "medium", "low"}
_CRITICALITY_MULTIPLIER = {"critical": 1.25, "high": 1.15, "medium": 1.0, "low": 0.85}
_SEV_WEIGHT = {"critical": 25.0, "high": 18.0, "medium": 10.0, "low": 4.0, "informational": 1.0}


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


def serialize_task(task: RemediationTask, include_history: bool = False) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    due = task.due_date
    if due and due.tzinfo is None:
        due = due.replace(tzinfo=timezone.utc)
    is_overdue = bool(
        due and due < now and task.status not in {"verified_closed", "risk_accepted", "rejected"}
    )
    data: dict[str, Any] = {
        "id": task.id,
        "title": task.title,
        "description": task.description,
        "vulnerability_id": task.vulnerability_id,
        "asset_identifier": task.asset_identifier,
        "source_id": task.source_id,
        "priority": task.priority,
        "status": task.status,
        "owner_id": task.owner_id,
        "assigned_by_id": task.assigned_by_id,
        "approved_by_id": task.approved_by_id,
        "due_date": task.due_date.isoformat() if task.due_date else None,
        "is_overdue": is_overdue,
        "verification_evidence": task.verification_evidence,
        "verified_at": task.verified_at.isoformat() if task.verified_at else None,
        "created_at": task.created_at.isoformat() if task.created_at else None,
        "updated_at": task.updated_at.isoformat() if task.updated_at else None,
    }
    if include_history:
        data["history"] = [
            {
                "id": h.id,
                "actor_id": h.actor_id,
                "action": h.action,
                "previous_status": h.previous_status,
                "new_status": h.new_status,
                "notes": h.notes,
                "created_at": h.created_at.isoformat() if h.created_at else None,
            }
            for h in (task.history or [])
        ]
    return data


def list_remediation_tasks(user: Any, filters: dict[str, Any]) -> dict[str, Any]:
    query = _scope_query(RemediationTask.query, RemediationTask, user)
    if filters.get("status"):
        query = query.filter(RemediationTask.status == str(filters["status"]).lower())
    if filters.get("priority"):
        query = query.filter(RemediationTask.priority == str(filters["priority"]).lower())
    if str(filters.get("overdue", "")).lower() == "true":
        now = datetime.now(timezone.utc)
        query = query.filter(
            RemediationTask.due_date.isnot(None),
            RemediationTask.due_date < now,
            RemediationTask.status.notin_(["verified_closed", "risk_accepted", "rejected"]),
        )
    page = max(1, int(filters.get("page", 1)))
    per_page = min(100, max(1, int(filters.get("per_page", 20))))
    pag = query.order_by(RemediationTask.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return {
        "items": [serialize_task(t) for t in pag.items],
        "total": pag.total,
        "page": page,
        "per_page": per_page,
        "pages": pag.pages,
    }


def create_remediation_task(payload: dict[str, Any], user: Any) -> RemediationTask:
    title = str(payload.get("title") or "").strip()
    if not title:
        raise ValueError("title is required")
    priority = str(payload.get("priority") or "medium").strip().lower()
    if priority not in VALID_PRIORITIES:
        raise ValueError(f"priority must be one of {sorted(VALID_PRIORITIES)}")

    source_id = payload.get("source_id")
    if source_id is not None:
        source_id = int(source_id)
        _ensure_source_access(user, source_id)

    vuln_id = payload.get("vulnerability_id")
    if vuln_id is not None:
        vuln = db.session.get(Vulnerability, int(vuln_id))
        if not vuln:
            raise ValueError("Referenced vulnerability not found")
        if vuln.source_id is not None:
            _ensure_source_access(user, vuln.source_id)
            if source_id is None:
                source_id = vuln.source_id

    task = RemediationTask(
        title=title[:255],
        description=str(payload.get("description") or "").strip(),
        vulnerability_id=int(vuln_id) if vuln_id is not None else None,
        asset_identifier=str(payload.get("asset_identifier") or "").strip()[:160] or None,
        source_id=source_id,
        priority=priority,
        status="open",
        owner_id=payload.get("owner_id"),
        assigned_by_id=user.id if payload.get("owner_id") else None,
        due_date=parse_optional_datetime(payload.get("due_date")),
        created_by_id=user.id,
    )
    db.session.add(task)
    db.session.flush()
    db.session.add(
        RemediationHistory(
            task_id=task.id,
            actor_id=user.id,
            action="created",
            previous_status=None,
            new_status="open",
            notes="Remediation task created",
        )
    )
    db.session.commit()
    record_audit_event(
        event_type="remediation.task_created",
        actor_id=user.id,
        resource_type="remediation_task",
        resource_id=str(task.id),
        details={"priority": priority, "asset_identifier": task.asset_identifier},
    )
    return task


def get_authorized_task(task_id: int, user: Any) -> RemediationTask | None:
    task = db.session.get(RemediationTask, task_id)
    if not task:
        return None
    if task.source_id is not None:
        _ensure_source_access(user, task.source_id)
    return task


def update_remediation_task(
    task: RemediationTask, payload: dict[str, Any], user: Any
) -> RemediationTask:
    prev_status = task.status
    if "owner_id" in payload:
        task.owner_id = payload["owner_id"]
        task.assigned_by_id = user.id
        db.session.add(
            RemediationHistory(
                task_id=task.id,
                actor_id=user.id,
                action="assigned",
                previous_status=prev_status,
                new_status=task.status,
                notes=f"Assigned to user {payload['owner_id']}",
            )
        )
    if "due_date" in payload:
        task.due_date = parse_optional_datetime(payload["due_date"])
    if "priority" in payload:
        prio = str(payload["priority"] or "").strip().lower()
        if prio not in VALID_PRIORITIES:
            raise ValueError(f"priority must be one of {sorted(VALID_PRIORITIES)}")
        task.priority = prio
    if "status" in payload:
        new_status = str(payload["status"] or "").strip().lower()
        if new_status not in VALID_TASK_STATUSES:
            raise ValueError(f"status must be one of {sorted(VALID_TASK_STATUSES)}")
        if new_status == "verified_closed":
            raise ValueError("Use the /verify endpoint with verification_evidence to close tasks")
        task.status = new_status
        db.session.add(
            RemediationHistory(
                task_id=task.id,
                actor_id=user.id,
                action="status_changed",
                previous_status=prev_status,
                new_status=new_status,
                notes=str(payload.get("notes") or "").strip(),
            )
        )
    db.session.commit()
    return task


def verify_and_close_task(
    task: RemediationTask, verification_evidence: str, user: Any
) -> RemediationTask:
    """Verify remediation evidence and close the task (requires remediation:approve)."""
    evidence = str(verification_evidence or "").strip()
    if len(evidence) < 10:
        raise ValueError("verification_evidence must be at least 10 characters before closure")
    prev_status = task.status
    now = datetime.now(timezone.utc)
    task.verification_evidence = evidence
    task.verified_at = now
    task.approved_by_id = user.id
    task.status = "verified_closed"

    db.session.add(
        RemediationHistory(
            task_id=task.id,
            actor_id=user.id,
            action="verified_closed",
            previous_status=prev_status,
            new_status="verified_closed",
            notes=evidence,
        )
    )

    if task.vulnerability_id and task.asset_identifier:
        v_asset = VulnerabilityAsset.query.filter_by(
            vulnerability_id=task.vulnerability_id,
            asset_identifier=task.asset_identifier,
        ).first()
        if v_asset:
            v_asset.status = "verified_fixed"
            v_asset.verified_at = now

    db.session.commit()
    record_audit_event(
        event_type="remediation.verified_closed",
        actor_id=user.id,
        resource_type="remediation_task",
        resource_id=str(task.id),
        details={"asset_identifier": task.asset_identifier},
    )
    return task


def serialize_risk_acceptance(ra: RiskAcceptance) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    exp = ra.expires_at
    if exp and exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    status = "expired" if ra.status == "approved" and exp and exp < now else ra.status
    return {
        "id": ra.id,
        "asset_identifier": ra.asset_identifier,
        "vulnerability_id": ra.vulnerability_id,
        "remediation_task_id": ra.remediation_task_id,
        "source_id": ra.source_id,
        "justification": ra.justification,
        "compensating_controls": ra.compensating_controls,
        "status": status,
        "requested_by_id": ra.requested_by_id,
        "approved_by_id": ra.approved_by_id,
        "expires_at": ra.expires_at.isoformat() if ra.expires_at else None,
        "reviewed_at": ra.reviewed_at.isoformat() if ra.reviewed_at else None,
        "created_at": ra.created_at.isoformat() if ra.created_at else None,
    }


def create_risk_acceptance(payload: dict[str, Any], user: Any) -> RiskAcceptance:
    justification = str(payload.get("justification") or "").strip()
    if len(justification) < 10:
        raise ValueError("justification must be at least 10 characters")
    expires_at = parse_optional_datetime(payload.get("expires_at"))
    if not expires_at or expires_at <= datetime.now(timezone.utc):
        raise ValueError("expires_at must be a future ISO-8601 datetime")

    source_id = payload.get("source_id")
    if source_id is not None:
        source_id = int(source_id)
        _ensure_source_access(user, source_id)

    ra = RiskAcceptance(
        asset_identifier=str(payload.get("asset_identifier") or "").strip()[:160] or None,
        vulnerability_id=payload.get("vulnerability_id"),
        remediation_task_id=payload.get("remediation_task_id"),
        source_id=source_id,
        justification=justification,
        compensating_controls=str(payload.get("compensating_controls") or "").strip(),
        status="pending",
        requested_by_id=user.id,
        expires_at=expires_at,
    )
    db.session.add(ra)
    db.session.commit()
    record_audit_event(
        event_type="risk_acceptance.requested",
        actor_id=user.id,
        resource_type="risk_acceptance",
        resource_id=str(ra.id),
        details={"asset_identifier": ra.asset_identifier},
    )
    return ra


def review_risk_acceptance(ra_id: int, decision: str, user: Any) -> RiskAcceptance:
    ra = db.session.get(RiskAcceptance, ra_id)
    if not ra:
        raise LookupError("Risk acceptance record not found")
    if ra.source_id is not None:
        _ensure_source_access(user, ra.source_id)
    cleaned = str(decision or "").strip().lower()
    if cleaned not in {"approved", "rejected"}:
        raise ValueError("decision must be 'approved' or 'rejected'")
    if ra.status != "pending":
        raise ValueError("Risk acceptance has already been reviewed")
    if ra.requested_by_id == user.id and "admin" not in user.get_role_names():
        raise PermissionError("Requesters cannot approve their own risk acceptance")

    ra.status = cleaned
    ra.approved_by_id = user.id
    ra.reviewed_at = datetime.now(timezone.utc)
    if cleaned == "approved" and ra.remediation_task_id:
        task = db.session.get(RemediationTask, ra.remediation_task_id)
        if task:
            prev = task.status
            task.status = "risk_accepted"
            db.session.add(
                RemediationHistory(
                    task_id=task.id,
                    actor_id=user.id,
                    action="risk_accepted",
                    previous_status=prev,
                    new_status="risk_accepted",
                    notes=f"Risk acceptance #{ra.id} approved",
                )
            )
    db.session.commit()
    record_audit_event(
        event_type=f"risk_acceptance.{cleaned}",
        actor_id=user.id,
        resource_type="risk_acceptance",
        resource_id=str(ra.id),
        details={"decision": cleaned},
    )
    return ra


def list_risk_acceptances(user: Any) -> list[dict[str, Any]]:
    query = _scope_query(RiskAcceptance.query, RiskAcceptance, user)
    return [serialize_risk_acceptance(r) for r in query.order_by(RiskAcceptance.id.desc()).all()]


def calculate_asset_risk_profile(
    asset_identifier: str,
    user: Any,
    criticality: str = "medium",
    asset_type: str = "host",
    source_id: int | None = None,
) -> AssetRiskProfile:
    """Compute and persist an asset's risk profile from vulnerabilities, alerts, TI, and ML."""
    ident = str(asset_identifier or "").strip()
    if not ident:
        raise ValueError("asset_identifier is required")
    crit = str(criticality or "medium").strip().lower()
    if crit not in VALID_CRITICALITIES:
        raise ValueError(f"criticality must be one of {sorted(VALID_CRITICALITIES)}")
    if source_id is not None:
        _ensure_source_access(user, int(source_id))

    # 1. Open vulnerabilities affecting this asset
    v_assets = VulnerabilityAsset.query.filter_by(asset_identifier=ident, status="affected").all()
    vuln_score = 0.0
    for va in v_assets:
        vuln = db.session.get(Vulnerability, va.vulnerability_id)
        if vuln and vuln.status in {"open", "in_progress"}:
            vuln_score += _SEV_WEIGHT.get(vuln.severity, 10.0)

    # 2. Open alerts linked via SecurityEvent hostname or source_ip
    event_ids = [
        e.id
        for e in SecurityEvent.query.filter(
            or_(SecurityEvent.hostname == ident, SecurityEvent.source_ip == ident)
        ).all()
    ]
    open_alerts = (
        Alert.query.filter(
            Alert.primary_event_id.in_(event_ids),
            Alert.status.in_(["new", "acknowledged", "investigating"]),
        ).count()
        if event_ids
        else 0
    )

    # 3. ML anomalies linked to this asset's events
    ml_anomalies = (
        AnomalyDetectionResult.query.filter(
            AnomalyDetectionResult.event_id.in_(event_ids),
            AnomalyDetectionResult.is_anomaly.is_(True),
        ).count()
        if event_ids
        else 0
    )

    # 4. Threat intelligence matches
    ti_matches = ThreatIndicatorMatch.query.filter_by(matched_value=ident).count()

    # 5. Open incidents mentioning asset in title/description
    open_incidents = SecurityIncident.query.filter(
        SecurityIncident.status.notin_(["resolved", "closed"]),
        or_(
            SecurityIncident.title.ilike(f"%{ident}%"),
            SecurityIncident.description.ilike(f"%{ident}%"),
        ),
    ).count()

    raw_score = (
        min(50.0, vuln_score)
        + min(25.0, open_alerts * 8.0)
        + min(15.0, ti_matches * 10.0)
        + min(10.0, ml_anomalies * 5.0)
        + min(15.0, open_incidents * 7.5)
    )
    final_score = round(min(100.0, raw_score * _CRITICALITY_MULTIPLIER[crit]), 2)
    if final_score >= 80:
        level = "critical"
    elif final_score >= 55:
        level = "high"
    elif final_score >= 25:
        level = "medium"
    else:
        level = "low"

    profile = AssetRiskProfile.query.filter_by(asset_identifier=ident).first()
    now = datetime.now(timezone.utc)
    if not profile:
        profile = AssetRiskProfile(
            asset_identifier=ident[:160],
            asset_type=asset_type[:64],
            criticality=crit,
            source_id=source_id,
            owner_id=user.id,
        )
        db.session.add(profile)
    else:
        if profile.source_id is not None:
            _ensure_source_access(user, profile.source_id)
        profile.criticality = crit
        if source_id is not None:
            profile.source_id = source_id

    profile.risk_score = final_score
    profile.risk_level = level
    profile.open_vulnerabilities_count = len(v_assets)
    profile.open_alerts_count = open_alerts
    profile.open_incidents_count = open_incidents
    profile.ml_anomaly_count = ml_anomalies
    profile.ti_match_count = ti_matches
    profile.score_factors = {
        "vulnerability_component": round(min(50.0, vuln_score), 2),
        "alert_component": round(min(25.0, open_alerts * 8.0), 2),
        "threat_intel_component": round(min(15.0, ti_matches * 10.0), 2),
        "ml_anomaly_component": round(min(10.0, ml_anomalies * 5.0), 2),
        "incident_component": round(min(15.0, open_incidents * 7.5), 2),
        "criticality_multiplier": _CRITICALITY_MULTIPLIER[crit],
    }
    trend = list(profile.risk_trend or [])
    trend.append({"timestamp": now.isoformat(), "risk_score": final_score})
    profile.risk_trend = trend[-30:]
    profile.last_calculated_at = now
    db.session.commit()
    return profile


def serialize_asset_risk(profile: AssetRiskProfile) -> dict[str, Any]:
    return {
        "id": profile.id,
        "asset_identifier": profile.asset_identifier,
        "asset_type": profile.asset_type,
        "criticality": profile.criticality,
        "source_id": profile.source_id,
        "owner_id": profile.owner_id,
        "risk_score": profile.risk_score,
        "risk_level": profile.risk_level,
        "open_vulnerabilities_count": profile.open_vulnerabilities_count,
        "open_alerts_count": profile.open_alerts_count,
        "open_incidents_count": profile.open_incidents_count,
        "ml_anomaly_count": profile.ml_anomaly_count,
        "ti_match_count": profile.ti_match_count,
        "score_factors": profile.score_factors,
        "risk_trend": profile.risk_trend,
        "last_calculated_at": (
            profile.last_calculated_at.isoformat() if profile.last_calculated_at else None
        ),
    }


def list_asset_risk_profiles(user: Any) -> list[dict[str, Any]]:
    query = _scope_query(AssetRiskProfile.query, AssetRiskProfile, user)
    profiles = query.order_by(AssetRiskProfile.risk_score.desc()).all()
    return [serialize_asset_risk(p) for p in profiles]
