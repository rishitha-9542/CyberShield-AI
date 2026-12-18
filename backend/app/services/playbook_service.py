"""Service layer for defensive incident response playbooks and analyst checklists."""

from datetime import datetime, timezone
from typing import Any

from app.extensions import db
from app.models.playbook import IncidentPlaybookRun, ResponsePlaybook
from app.models.soc import IncidentActivity, SecurityIncident
from app.services.audit_service import record_audit_event

DEFAULT_PLAYBOOKS = [
    {
        "code": "PB-CRED-001",
        "title": "Brute-Force & Credential Compromise Triage",
        "category": "credential_compromise",
        "severity_scope": "high",
        "description": "Defensive checklist for investigating authentication anomalies.",
        "steps_json": [
            {
                "step_number": 1,
                "title": "Verify source IP and account scope",
                "guidance": "Inspect normalized auth events and check whether logins succeeded.",
                "required": True,
            },
            {
                "step_number": 2,
                "title": "Check MFA and active sessions",
                "guidance": (
                    "Confirm MFA enforcement and revoke suspicious refresh tokens if needed."
                ),
                "required": True,
            },
            {
                "step_number": 3,
                "title": "Document evidence and close triage",
                "guidance": "Attach observed event IDs to the investigation record.",
                "required": True,
            },
        ],
    },
    {
        "code": "PB-TI-002",
        "title": "Threat Intelligence IOC Match Investigation",
        "category": "network_anomaly",
        "severity_scope": "critical",
        "description": "Defensive triage for confirmed IOC matches against telemetry.",
        "steps_json": [
            {
                "step_number": 1,
                "title": "Validate indicator confidence and provenance",
                "guidance": "Review feed source, expiration, and matched event attributes.",
                "required": True,
            },
            {
                "step_number": 2,
                "title": "Scope affected hosts and accounts",
                "guidance": "Query correlated events across authorized log sources.",
                "required": True,
            },
        ],
    },
    {
        "code": "PB-VULN-003",
        "title": "Critical Vulnerability Exposure Response",
        "category": "vulnerability_exploitation",
        "severity_scope": "critical",
        "description": "Coordinated remediation and compensating control verification.",
        "steps_json": [
            {
                "step_number": 1,
                "title": "Confirm affected asset inventory",
                "guidance": "Verify exposed assets and criticality classification.",
                "required": True,
            },
            {
                "step_number": 2,
                "title": "Assign remediation task and verify patch",
                "guidance": "Require verification evidence before closing remediation.",
                "required": True,
            },
        ],
    },
]


def seed_default_playbooks() -> list[ResponsePlaybook]:
    """Idempotently seed standard defensive SOC response playbooks."""
    out: list[ResponsePlaybook] = []
    for item in DEFAULT_PLAYBOOKS:
        pb = ResponsePlaybook.query.filter_by(code=item["code"]).first()
        if not pb:
            pb = ResponsePlaybook(**item, is_active=True)
            db.session.add(pb)
        out.append(pb)
    db.session.commit()
    return out


def serialize_playbook(pb: ResponsePlaybook) -> dict[str, Any]:
    return {
        "id": pb.id,
        "code": pb.code,
        "title": pb.title,
        "category": pb.category,
        "severity_scope": pb.severity_scope,
        "description": pb.description,
        "steps": pb.steps_json or [],
        "is_active": pb.is_active,
        "created_at": pb.created_at.isoformat() if pb.created_at else None,
    }


def serialize_playbook_run(run: IncidentPlaybookRun) -> dict[str, Any]:
    steps = run.step_states or []
    completed_count = sum(1 for s in steps if s.get("completed"))
    return {
        "id": run.id,
        "incident_id": run.incident_id,
        "playbook_id": run.playbook_id,
        "playbook_code": run.playbook.code if run.playbook else None,
        "playbook_title": run.playbook.title if run.playbook else None,
        "assigned_to_id": run.assigned_to_id,
        "status": run.status,
        "progress": f"{completed_count}/{len(steps)}",
        "steps": steps,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "completed_at": run.completed_at.isoformat() if run.completed_at else None,
    }


def create_playbook(payload: dict[str, Any], user: Any) -> ResponsePlaybook:
    code = str(payload.get("code") or "").strip().upper()
    title = str(payload.get("title") or "").strip()
    steps = payload.get("steps")
    if not code or not title:
        raise ValueError("code and title are required")
    if not isinstance(steps, list) or not steps:
        raise ValueError("steps must be a non-empty list")
    if ResponsePlaybook.query.filter_by(code=code).first():
        raise ValueError(f"Playbook {code} already exists")

    normalized_steps = []
    for idx, step in enumerate(steps, start=1):
        s_title = str(step.get("title") or "").strip()
        if not s_title:
            raise ValueError("Each playbook step requires a title")
        normalized_steps.append(
            {
                "step_number": int(step.get("step_number") or idx),
                "title": s_title[:200],
                "guidance": str(step.get("guidance") or "").strip(),
                "required": bool(step.get("required", True)),
            }
        )

    pb = ResponsePlaybook(
        code=code[:48],
        title=title[:200],
        category=str(payload.get("category") or "general").strip()[:64],
        severity_scope=str(payload.get("severity_scope") or "all").strip()[:32],
        description=str(payload.get("description") or "").strip(),
        steps_json=normalized_steps,
        created_by_id=user.id,
    )
    db.session.add(pb)
    db.session.commit()
    return pb


def attach_playbook_to_incident(
    incident_id: int, playbook_id: int, user: Any
) -> IncidentPlaybookRun:
    inc = db.session.get(SecurityIncident, incident_id)
    if not inc:
        raise LookupError("Security incident not found")
    pb = db.session.get(ResponsePlaybook, playbook_id)
    if not pb or not pb.is_active:
        raise LookupError("Active response playbook not found")

    existing = IncidentPlaybookRun.query.filter_by(
        incident_id=incident_id, playbook_id=playbook_id
    ).first()
    if existing:
        return existing

    step_states = [
        {
            "step_number": s["step_number"],
            "title": s["title"],
            "guidance": s.get("guidance", ""),
            "required": bool(s.get("required", True)),
            "completed": False,
            "completed_by_id": None,
            "completed_at": None,
            "notes": "",
        }
        for s in (pb.steps_json or [])
    ]
    run = IncidentPlaybookRun(
        incident_id=incident_id,
        playbook_id=playbook_id,
        assigned_to_id=user.id,
        status="in_progress",
        step_states=step_states,
    )
    db.session.add(run)
    db.session.add(
        IncidentActivity(
            incident_id=incident_id,
            actor_id=user.id,
            actor_email=user.email,
            activity_type="playbook_attached",
            details_json={"playbook_code": pb.code, "playbook_title": pb.title},
        )
    )
    db.session.commit()
    record_audit_event(
        event_type="playbook.attached",
        outcome="success",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="incident_playbook_run",
        resource_id=str(run.id),
        details={"incident_id": incident_id, "playbook_code": pb.code},
    )
    return run


def update_playbook_step(
    run_id: int, step_number: int, completed: bool, notes: str, user: Any
) -> IncidentPlaybookRun:
    run = db.session.get(IncidentPlaybookRun, run_id)
    if not run:
        raise LookupError("Playbook run not found")

    now = datetime.now(timezone.utc)
    updated_steps = []
    found = False
    for step in run.step_states or []:
        copy = dict(step)
        if int(copy["step_number"]) == int(step_number):
            found = True
            copy["completed"] = bool(completed)
            copy["completed_by_id"] = user.id if completed else None
            copy["completed_at"] = now.isoformat() if completed else None
            if notes is not None:
                copy["notes"] = str(notes).strip()
        updated_steps.append(copy)

    if not found:
        raise LookupError(f"Step {step_number} not found in playbook run")

    run.step_states = updated_steps
    all_required_done = all(s.get("completed") for s in updated_steps if s.get("required", True))
    if all_required_done:
        run.status = "completed"
        run.completed_at = now
    else:
        run.status = "in_progress"
        run.completed_at = None

    db.session.add(
        IncidentActivity(
            incident_id=run.incident_id,
            actor_id=user.id,
            actor_email=user.email,
            activity_type="playbook_step_updated",
            details_json={"run_id": run.id, "step_number": step_number, "completed": completed},
        )
    )
    db.session.commit()
    return run
