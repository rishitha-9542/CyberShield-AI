"""Service layer for compliance frameworks, controls, assessments, evidence, and gaps."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import or_

from app.extensions import db
from app.models.compliance import (
    ComplianceAssessment,
    ComplianceControl,
    ComplianceEvidence,
    ComplianceFramework,
    ComplianceGap,
)
from app.models.logs import LogSource
from app.schemas.vulnerability import parse_optional_datetime
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import get_accessible_source_ids, user_can_access_source

VALID_CONTROL_STATUSES = {
    "not_assessed",
    "implemented",
    "partially_implemented",
    "non_compliant",
    "not_applicable",
}
VALID_VERIFICATION_MODES = {"manual_configured", "automated_telemetry"}
VALID_VERIFICATION_TYPES = {"configured_attestation", "automated_signal"}
VALID_EVIDENCE_TYPES = {"document_ref", "log_query", "config_snapshot", "ticket_ref"}
VALID_GAP_STATUSES = {"open", "in_remediation", "closed"}
VALID_GAP_SEVERITIES = {"critical", "high", "medium", "low"}

_STATUS_SCORE = {
    "implemented": 1.0,
    "partially_implemented": 0.5,
    "non_compliant": 0.0,
    "not_assessed": 0.0,
}

DEFAULT_FRAMEWORKS = [
    {
        "code": "ISO_27001",
        "name": "ISO/IEC 27001",
        "version": "2022",
        "description": "Information security management system controls (metadata catalog).",
        "controls": [
            (
                "A.5.15",
                "Access Control Policy",
                "Organizational",
                "manual_configured",
                "Define and enforce role-based access to information assets.",
            ),
            (
                "A.8.15",
                "Logging and Event Monitoring",
                "Technological",
                "automated_telemetry",
                "Record and protect security logs from authorized systems.",
            ),
            (
                "A.8.8",
                "Management of Technical Vulnerabilities",
                "Technological",
                "automated_telemetry",
                "Identify, prioritize, and remediate technical vulnerabilities.",
            ),
        ],
    },
    {
        "code": "NIST_CSF",
        "name": "NIST Cybersecurity Framework",
        "version": "2.0",
        "description": (
            "Risk-based cybersecurity outcomes across Govern, Identify, Protect, "
            "Detect, Respond, Recover."
        ),
        "controls": [
            (
                "ID.AM-01",
                "Asset Inventory Maintenance",
                "Identify",
                "manual_configured",
                "Maintain an accurate inventory of authorized hardware and software assets.",
            ),
            (
                "DE.CM-01",
                "Continuous Network & Log Monitoring",
                "Detect",
                "automated_telemetry",
                "Monitor networks and telemetry sources for anomalous activity.",
            ),
            (
                "RS.MA-01",
                "Incident Management Execution",
                "Respond",
                "manual_configured",
                "Triage, investigate, and manage declared security incidents.",
            ),
        ],
    },
    {
        "code": "CIS_CONTROLS",
        "name": "CIS Critical Security Controls",
        "version": "8.0",
        "description": "Prioritized defensive safeguard categories.",
        "controls": [
            (
                "CIS-07",
                "Continuous Vulnerability Management",
                "Vulnerability",
                "automated_telemetry",
                "Continuously assess and remediate known vulnerabilities.",
            ),
            (
                "CIS-08",
                "Audit Log Management",
                "Logging",
                "automated_telemetry",
                "Collect, alert, and retain audit logs for security analysis.",
            ),
            (
                "CIS-17",
                "Incident Response Management",
                "Operations",
                "manual_configured",
                "Establish and test incident response workflows and roles.",
            ),
        ],
    },
]


def _ensure_source_access(user: Any, source_id: int) -> None:
    source = db.session.get(LogSource, source_id)
    if not source:
        raise ValueError("Referenced log source not found")
    if not user_can_access_source(user, source):
        raise PermissionError("Not authorized to access the specified log source")


def seed_default_frameworks() -> list[ComplianceFramework]:
    """Idempotently seed high-level ISO 27001, NIST CSF, and CIS Controls structures."""
    frameworks: list[ComplianceFramework] = []
    for fw_def in DEFAULT_FRAMEWORKS:
        fw = ComplianceFramework.query.filter_by(code=fw_def["code"]).first()
        if not fw:
            fw = ComplianceFramework(
                code=fw_def["code"],
                name=fw_def["name"],
                version=fw_def["version"],
                description=fw_def["description"],
                is_active=True,
            )
            db.session.add(fw)
            db.session.flush()
        for code, title, domain, mode, desc in fw_def["controls"]:
            existing = ComplianceControl.query.filter_by(
                framework_id=fw.id, control_code=code
            ).first()
            if not existing:
                db.session.add(
                    ComplianceControl(
                        framework_id=fw.id,
                        control_code=code,
                        title=title,
                        domain=domain,
                        verification_mode=mode,
                        description=desc,
                        status="not_assessed",
                    )
                )
        frameworks.append(fw)
    db.session.commit()
    return frameworks


def _accessible_controls(framework_id: int, user: Any) -> list[ComplianceControl]:
    query = ComplianceControl.query.filter_by(framework_id=framework_id)
    if "admin" not in user.get_role_names():
        accessible = get_accessible_source_ids(user)
        if accessible:
            query = query.filter(
                or_(
                    ComplianceControl.source_id.is_(None),
                    ComplianceControl.source_id.in_(accessible),
                )
            )
        else:
            query = query.filter(ComplianceControl.source_id.is_(None))
    return query.order_by(ComplianceControl.control_code.asc()).all()


def calculate_framework_score(framework: ComplianceFramework, user: Any) -> dict[str, Any]:
    """Calculate documented readiness score distinguishing configured vs. automated controls."""
    controls = _accessible_controls(framework.id, user)
    applicable = [c for c in controls if c.status != "not_applicable"]
    total_applicable = len(applicable)
    points = sum(_STATUS_SCORE.get(c.status, 0.0) for c in applicable)
    readiness_pct = round((points / total_applicable) * 100.0, 2) if total_applicable else 0.0

    configured_count = sum(1 for c in controls if c.verification_mode == "manual_configured")
    auto_verified_count = sum(
        1
        for c in controls
        if c.verification_mode == "automated_telemetry" and c.status == "implemented"
    )
    open_gaps = ComplianceGap.query.filter_by(framework_id=framework.id, status="open").count()

    return {
        "framework_id": framework.id,
        "code": framework.code,
        "name": framework.name,
        "version": framework.version,
        "total_controls": len(controls),
        "applicable_controls": total_applicable,
        "readiness_score_percent": readiness_pct,
        "configured_controls_count": configured_count,
        "automated_verified_controls_count": auto_verified_count,
        "open_gaps_count": open_gaps,
        "methodology": (
            "Weighted average over applicable controls: implemented=1.0, "
            "partially_implemented=0.5, non_compliant=0.0, not_assessed=0.0; "
            "not_applicable controls are excluded from denominator."
        ),
        "disclaimer": (
            "Readiness score reflects internal assessments and configured telemetry checks only; "
            "it does not constitute formal regulatory certification or external audit attestation."
        ),
    }


def serialize_control(ctrl: ComplianceControl) -> dict[str, Any]:
    return {
        "id": ctrl.id,
        "framework_id": ctrl.framework_id,
        "control_code": ctrl.control_code,
        "title": ctrl.title,
        "domain": ctrl.domain,
        "description": ctrl.description,
        "verification_mode": ctrl.verification_mode,
        "status": ctrl.status,
        "owner_id": ctrl.owner_id,
        "source_id": ctrl.source_id,
        "updated_at": ctrl.updated_at.isoformat() if ctrl.updated_at else None,
    }


def create_control(framework_id: int, payload: dict[str, Any], user: Any) -> ComplianceControl:
    fw = db.session.get(ComplianceFramework, framework_id)
    if not fw:
        raise LookupError("Compliance framework not found")
    code = str(payload.get("control_code") or "").strip()
    title = str(payload.get("title") or "").strip()
    if not code or not title:
        raise ValueError("control_code and title are required")
    mode = str(payload.get("verification_mode") or "manual_configured").strip().lower()
    if mode not in VALID_VERIFICATION_MODES:
        raise ValueError(f"verification_mode must be one of {sorted(VALID_VERIFICATION_MODES)}")
    source_id = payload.get("source_id")
    if source_id is not None:
        source_id = int(source_id)
        _ensure_source_access(user, source_id)
    if ComplianceControl.query.filter_by(framework_id=framework_id, control_code=code).first():
        raise ValueError(f"Control {code} already exists in framework {fw.code}")

    ctrl = ComplianceControl(
        framework_id=framework_id,
        control_code=code[:48],
        title=title[:255],
        domain=str(payload.get("domain") or "General").strip()[:120],
        description=str(payload.get("description") or "").strip(),
        verification_mode=mode,
        owner_id=payload.get("owner_id"),
        source_id=source_id,
    )
    db.session.add(ctrl)
    db.session.commit()
    return ctrl


def assess_control(control_id: int, payload: dict[str, Any], user: Any) -> ComplianceAssessment:
    ctrl = db.session.get(ComplianceControl, control_id)
    if not ctrl:
        raise LookupError("Compliance control not found")
    if ctrl.source_id is not None:
        _ensure_source_access(user, ctrl.source_id)

    status = str(payload.get("status") or "").strip().lower()
    if status not in VALID_CONTROL_STATUSES or status == "not_assessed":
        raise ValueError(
            "status must be implemented, partially_implemented, non_compliant, or not_applicable"
        )
    v_type = str(payload.get("verification_type") or "configured_attestation").strip().lower()
    if v_type not in VALID_VERIFICATION_TYPES:
        raise ValueError(f"verification_type must be one of {sorted(VALID_VERIFICATION_TYPES)}")

    assessment = ComplianceAssessment(
        framework_id=ctrl.framework_id,
        control_id=ctrl.id,
        assessor_id=user.id,
        status=status,
        verification_type=v_type,
        notes=str(payload.get("notes") or "").strip(),
        assessed_at=datetime.now(timezone.utc),
    )
    ctrl.status = status
    db.session.add(assessment)
    db.session.commit()

    record_audit_event(
        event_type="compliance.control_assessed",
        actor_id=user.id,
        resource_type="compliance_control",
        resource_id=str(ctrl.id),
        details={"control_code": ctrl.control_code, "status": status, "verification_type": v_type},
    )
    return assessment


def attach_evidence(assessment_id: int, payload: dict[str, Any], user: Any) -> ComplianceEvidence:
    assessment = db.session.get(ComplianceAssessment, assessment_id)
    if not assessment:
        raise LookupError("Compliance assessment not found")
    ctrl = db.session.get(ComplianceControl, assessment.control_id)
    if ctrl and ctrl.source_id is not None:
        _ensure_source_access(user, ctrl.source_id)

    ev_type = str(payload.get("evidence_type") or "document_ref").strip().lower()
    if ev_type not in VALID_EVIDENCE_TYPES:
        raise ValueError(f"evidence_type must be one of {sorted(VALID_EVIDENCE_TYPES)}")
    title = str(payload.get("title") or "").strip()
    provenance = str(payload.get("provenance_source") or "").strip()
    if not title or not provenance:
        raise ValueError("title and provenance_source are required")

    source_id = payload.get("source_id")
    if source_id is not None:
        source_id = int(source_id)
        _ensure_source_access(user, source_id)

    ev = ComplianceEvidence(
        assessment_id=assessment.id,
        control_id=assessment.control_id,
        evidence_type=ev_type,
        title=title[:255],
        provenance_source=provenance[:160],
        reference_uri=str(payload.get("reference_uri") or "").strip()[:512],
        checksum_sha256=str(payload.get("checksum_sha256") or "").strip()[:64] or None,
        uploaded_by_id=user.id,
        source_id=source_id,
    )
    db.session.add(ev)
    db.session.commit()
    return ev


def create_gap(control_id: int, payload: dict[str, Any], user: Any) -> ComplianceGap:
    ctrl = db.session.get(ComplianceControl, control_id)
    if not ctrl:
        raise LookupError("Compliance control not found")
    if ctrl.source_id is not None:
        _ensure_source_access(user, ctrl.source_id)

    title = str(payload.get("title") or "").strip()
    if not title:
        raise ValueError("title is required")
    sev = str(payload.get("severity") or "medium").strip().lower()
    if sev not in VALID_GAP_SEVERITIES:
        raise ValueError(f"severity must be one of {sorted(VALID_GAP_SEVERITIES)}")

    gap = ComplianceGap(
        framework_id=ctrl.framework_id,
        control_id=ctrl.id,
        title=title[:255],
        description=str(payload.get("description") or "").strip(),
        severity=sev,
        status="open",
        remediation_task_id=payload.get("remediation_task_id"),
        owner_id=payload.get("owner_id"),
        due_date=parse_optional_datetime(payload.get("due_date")),
    )
    db.session.add(gap)
    db.session.commit()
    return gap


def serialize_assessment(a: ComplianceAssessment) -> dict[str, Any]:
    return {
        "id": a.id,
        "framework_id": a.framework_id,
        "control_id": a.control_id,
        "assessor_id": a.assessor_id,
        "status": a.status,
        "verification_type": a.verification_type,
        "notes": a.notes,
        "assessed_at": a.assessed_at.isoformat() if a.assessed_at else None,
        "evidence": [
            {
                "id": ev.id,
                "evidence_type": ev.evidence_type,
                "title": ev.title,
                "provenance_source": ev.provenance_source,
                "reference_uri": ev.reference_uri,
                "checksum_sha256": ev.checksum_sha256,
                "collected_at": ev.collected_at.isoformat() if ev.collected_at else None,
            }
            for ev in (a.evidence_items or [])
        ],
    }


def serialize_gap(g_obj: ComplianceGap) -> dict[str, Any]:
    return {
        "id": g_obj.id,
        "framework_id": g_obj.framework_id,
        "control_id": g_obj.control_id,
        "title": g_obj.title,
        "description": g_obj.description,
        "severity": g_obj.severity,
        "status": g_obj.status,
        "remediation_task_id": g_obj.remediation_task_id,
        "owner_id": g_obj.owner_id,
        "due_date": g_obj.due_date.isoformat() if g_obj.due_date else None,
        "created_at": g_obj.created_at.isoformat() if g_obj.created_at else None,
    }
