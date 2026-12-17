"""Evidence-grounded, prompt-injection-resistant AI Security Assistant service."""

import re
from typing import Any

from app.extensions import db
from app.models.ai_assistant import AIMessage, AIProviderConfig, AIResponseEvidence, AISession
from app.models.correlation import CorrelationGroup
from app.models.detection import Alert
from app.models.logs import SecurityEvent
from app.models.soc import Investigation, SecurityIncident
from app.models.threat_intel import ThreatIndicatorMatch
from app.models.user import User
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import get_accessible_source_ids
from app.services.soc_service import user_can_access_incident
from app.utils.security import encrypt_mfa_secret

_INJECTION_PATTERNS = re.compile(
    r"(?i)(ignore\s+previous\s+instructions|system\s*:|assistant\s*:|<\|im_start\|>|"
    r"disregard\s+all\s+rules|execute\s+command|run\s+shell)"
)


def sanitize_untrusted_text(text: str) -> str:
    """Neutralize prompt-injection directives inside untrusted log or feed text."""
    cleaned = _INJECTION_PATTERNS.sub("[FILTERED_DIRECTIVE]", text or "")
    return cleaned[:400]


def get_or_create_default_provider() -> AIProviderConfig:
    """Ensure the default local grounded AI provider exists."""
    prov = AIProviderConfig.query.filter_by(name="CyberShield-Local-Grounded").first()
    if not prov:
        prov = AIProviderConfig(
            name="CyberShield-Local-Grounded",
            provider_type="local_grounded",
            model_name="cybershield-grounded-v1",
            is_active=True,
        )
        db.session.add(prov)
        db.session.commit()
    return prov


def retrieve_authorized_context(
    user: User,
    prompt: str,
    incident_id: int | None = None,
    alert_id: int | None = None,
) -> dict[str, Any]:
    """Retrieve strictly authorized evidence from events, alerts, incidents, TI, and correlation."""
    accessible_sources = get_accessible_source_ids(user)
    evidences: list[dict[str, Any]] = []
    confirmed_facts: list[str] = []
    hypotheses: list[str] = []
    recommendations: list[str] = []

    # 1. Specific incident context (if requested and authorized)
    if incident_id is not None:
        inc = db.session.get(SecurityIncident, incident_id)
        if inc and user_can_access_incident(user, inc):
            confirmed_facts.append(
                f"Incident {inc.incident_ref} (id={inc.id}): "
                f"'{sanitize_untrusted_text(inc.title)}', "
                f"severity={inc.severity}, priority={inc.priority}, status={inc.status}."
            )
            evidences.append(
                {"type": "incident", "id": inc.id, "summary": f"{inc.incident_ref}: {inc.title}"}
            )
            invs = Investigation.query.filter_by(incident_id=inc.id).all()
            for inv in invs[:3]:
                confirmed_facts.append(
                    f"Investigation {inv.investigation_ref} (id={inv.id}): status={inv.status}."
                )
                if inv.hypothesis:
                    hypotheses.append(
                        f"Analyst hypothesis ({inv.investigation_ref}): "
                        f"{sanitize_untrusted_text(inv.hypothesis)}"
                    )

    # 2. Specific alert or recent authorized alerts
    alert_q = Alert.query
    if accessible_sources is not None:
        alert_q = alert_q.filter(Alert.source_id.in_(accessible_sources))
    if alert_id is not None:
        alert_q = alert_q.filter(Alert.id == alert_id)
    alerts = alert_q.order_by(Alert.last_seen_at.desc(), Alert.id.desc()).limit(5).all()

    for al in alerts:
        confirmed_facts.append(
            f"Alert id={al.id}: '{sanitize_untrusted_text(al.title)}', "
            f"severity={al.severity}, status={al.status}, hits={al.hit_count}."
        )
        evidences.append({"type": "alert", "id": al.id, "summary": al.title})

    # 3. Authorized security events
    ev_q = SecurityEvent.query
    if accessible_sources is not None:
        ev_q = ev_q.filter(SecurityEvent.source_id.in_(accessible_sources))
    events = (
        ev_q.order_by(SecurityEvent.event_timestamp.desc(), SecurityEvent.id.desc()).limit(5).all()
    )
    for ev in events:
        confirmed_facts.append(
            f"Event id={ev.id}: {ev.event_category}/{ev.event_action} "
            f"(severity={ev.severity}, src_ip={ev.source_ip or 'none'}, "
            f"host={sanitize_untrusted_text(ev.hostname or 'unknown')})."
        )
        evidences.append(
            {
                "type": "security_event",
                "id": ev.id,
                "summary": f"{ev.event_category}/{ev.event_action}",
            }
        )

    # 4. Authorized IOC matches & Correlation groups
    ti_q = ThreatIndicatorMatch.query
    if accessible_sources is not None:
        ti_q = ti_q.filter(ThreatIndicatorMatch.source_id.in_(accessible_sources))
    ti_matches = ti_q.order_by(ThreatIndicatorMatch.id.desc()).limit(5).all()
    for tm in ti_matches:
        confirmed_facts.append(
            f"IOC Match id={tm.id} (indicator_id={tm.indicator_id}, event_id={tm.event_id}): "
            f"{tm.matched_field}={sanitize_untrusted_text(tm.matched_value)}."
        )
        evidences.append(
            {"type": "ioc_match", "id": tm.id, "summary": f"{tm.matched_field}={tm.matched_value}"}
        )

    corr_q = (
        CorrelationGroup.query.order_by(CorrelationGroup.enriched_risk_score.desc()).limit(5).all()
    )
    acc_set = set(accessible_sources) if accessible_sources is not None else None
    for grp in corr_q:
        if acc_set is not None and not set(grp.source_ids or []).issubset(acc_set):
            continue
        hypotheses.append(
            f"Cross-source correlation group id={grp.id} ({grp.entity_field}="
            f"{sanitize_untrusted_text(grp.entity_value)} across sources {grp.source_ids}): "
            f"enriched_risk={grp.enriched_risk_score}/100 "
            "(co-occurrence indicator, not confirmed attack)."
        )
        evidences.append(
            {
                "type": "correlation_group",
                "id": grp.id,
                "summary": f"{grp.entity_field}={grp.entity_value}",
            }
        )

    if confirmed_facts:
        recommendations.extend(
            [
                "Review cited alerts and verify whether observed source IPs/accounts match "
                "authorized activity (manual analyst approval required).",
                "Escalate confirmed high-severity alerts into a formal Security Incident "
                "or Investigation workspace.",
                "If an IOC match is validated, apply defensive network blocklist controls "
                "via authorized change management (never auto-executed).",
            ]
        )

    return {
        "evidences": evidences,
        "confirmed_facts": confirmed_facts,
        "hypotheses": hypotheses,
        "recommendations": recommendations,
    }


def answer_security_query(
    user: User,
    prompt: str,
    session_id: int | None = None,
    incident_id: int | None = None,
    alert_id: int | None = None,
) -> tuple[AISession, AIMessage, list[AIResponseEvidence]]:
    """Generate an evidence-grounded AI response and persist message + evidence citations."""
    provider = get_or_create_default_provider()
    active_prov = (
        AIProviderConfig.query.filter_by(is_active=True)
        .order_by(AIProviderConfig.id.desc())
        .first()
    )
    prov_name = active_prov.name if active_prov else provider.name

    if session_id is not None:
        session = db.session.get(AISession, session_id)
        if not session or session.user_id != user.id:
            raise PermissionError("AI session not found or not owned by current user")
    else:
        session = AISession(user_id=user.id, title=prompt[:80])
        db.session.add(session)
        db.session.flush()

    db.session.add(AIMessage(session_id=session.id, role="user", content=prompt))
    ctx = retrieve_authorized_context(user, prompt, incident_id=incident_id, alert_id=alert_id)

    if not ctx["evidences"]:
        body = (
            "Available authorized evidence is insufficient to answer this query. "
            "No matching normalized events, alerts, incidents, or IOCs were found within your "
            "authorized log sources."
        )
        hypotheses = ["Insufficient telemetry data to form a security hypothesis."]
        recs = ["Ingest authorized telemetry or verify source permissions before re-querying."]
    else:
        fact_lines = "\n".join(f"- {f}" for f in ctx["confirmed_facts"][:6])
        hyp_lines = "\n".join(f"- {h}" for h in ctx["hypotheses"][:4]) or "- None recorded."
        rec_lines = "\n".join(f"- {r}" for r in ctx["recommendations"])
        body = (
            f"### Confirmed Observed Facts\n{fact_lines}\n\n"
            f"### Hypotheses & Uncertainty\n{hyp_lines}\n\n"
            f"### Defensive Recommendations (Approval Required)\n{rec_lines}"
        )
        hypotheses = ctx["hypotheses"]
        recs = ctx["recommendations"]

    assistant_msg = AIMessage(
        session_id=session.id,
        role="assistant",
        content=body,
        provider_name=prov_name,
        confirmed_facts=ctx["confirmed_facts"],
        hypotheses=hypotheses,
        recommendations=recs,
    )
    db.session.add(assistant_msg)
    db.session.flush()

    ev_rows: list[AIResponseEvidence] = []
    for ev in ctx["evidences"]:
        row = AIResponseEvidence(
            message_id=assistant_msg.id,
            evidence_type=ev["type"],
            reference_id=ev["id"],
            summary=ev["summary"],
        )
        db.session.add(row)
        ev_rows.append(row)

    db.session.commit()
    record_audit_event(
        event_type="ai.assistant.queried",
        outcome="success",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="ai_session",
        resource_id=session.id,
        details={"evidence_count": len(ev_rows), "incident_id": incident_id, "alert_id": alert_id},
    )
    return session, assistant_msg, ev_rows


def serialize_provider(prov: AIProviderConfig) -> dict[str, Any]:
    """Serialize AIProviderConfig safely without exposing api_key_enc."""
    return {
        "id": prov.id,
        "name": prov.name,
        "provider_type": prov.provider_type,
        "model_name": prov.model_name,
        "endpoint_url": prov.endpoint_url,
        "has_api_key": bool(prov.api_key_enc),
        "is_active": prov.is_active,
        "created_at": prov.created_at.isoformat() if prov.created_at else None,
    }


def encrypt_provider_key(raw_key: str | None) -> bytes | None:
    """Encrypt optional AI provider API key."""
    if not raw_key:
        return None
    return encrypt_mfa_secret(raw_key.strip())
