"""Evidence-Grounded AI Security Assistant REST API endpoints."""

from flask import Blueprint, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.ai_assistant import AIMessage, AIProviderConfig, AIResponseEvidence, AISession
from app.models.soc import SecurityIncident
from app.schemas.ai_assistant import AIChatSchema, CreateAISessionSchema, CreateProviderConfigSchema
from app.services.ai_assistant_service import (
    answer_security_query,
    encrypt_provider_key,
    get_or_create_default_provider,
    serialize_provider,
)
from app.services.audit_service import record_audit_event
from app.services.soc_service import user_can_access_incident
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

ai_bp = Blueprint("ai", __name__, url_prefix="/ai")


@ai_bp.get("/providers")
@require_permissions("ai:read")
def list_providers():
    """List configured AI providers without exposing API keys."""
    get_or_create_default_provider()
    provs = AIProviderConfig.query.order_by(AIProviderConfig.id.asc()).all()
    return success_response(
        data={"providers": [serialize_provider(p) for p in provs]}, status_code=200
    )


@ai_bp.post("/providers")
@require_permissions("ai:admin")
def create_provider():
    """Configure an AI provider with encrypted optional API key."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateProviderConfigSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    name = data["name"].strip()
    if AIProviderConfig.query.filter_by(name=name).first():
        return error_response("CONFLICT", "AI provider with that name already exists", 409)

    prov = AIProviderConfig(
        name=name,
        provider_type=data["provider_type"],
        model_name=data["model_name"],
        endpoint_url=data.get("endpoint_url"),
        api_key_enc=encrypt_provider_key(data.get("api_key")),
        is_active=data["is_active"],
        created_by=g.current_user.id,
    )
    db.session.add(prov)
    db.session.commit()
    record_audit_event(
        event_type="ai.provider.configured",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="ai_provider",
        resource_id=prov.id,
        details={"name": prov.name, "provider_type": prov.provider_type},
    )
    return success_response(data={"provider": serialize_provider(prov)}, status_code=201)


@ai_bp.get("/sessions")
@require_permissions("ai:read")
def list_sessions():
    """List current user's AI assistant conversation sessions."""
    sessions = (
        AISession.query.filter_by(user_id=g.current_user.id).order_by(AISession.id.desc()).all()
    )
    return success_response(
        data={
            "sessions": [
                {
                    "id": s.id,
                    "session_uuid": s.session_uuid,
                    "title": s.title,
                    "created_at": s.created_at.isoformat() if s.created_at else None,
                }
                for s in sessions
            ]
        },
        status_code=200,
    )


@ai_bp.post("/sessions")
@require_permissions("ai:write")
def create_session():
    """Create a new AI assistant session."""
    payload = request.get_json(silent=True) or {}
    try:
        data = CreateAISessionSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    session = AISession(user_id=g.current_user.id, title=data["title"].strip())
    db.session.add(session)
    db.session.commit()
    return success_response(
        data={
            "session": {
                "id": session.id,
                "session_uuid": session.session_uuid,
                "title": session.title,
            }
        },
        status_code=201,
    )


@ai_bp.get("/sessions/<int:session_id>")
@require_permissions("ai:read")
def get_session(session_id: int):
    """Retrieve messages and evidence citations for a user-owned AI session."""
    session = db.session.get(AISession, session_id)
    if not session:
        return error_response("NOT_FOUND", "AI session not found", 404)
    if session.user_id != g.current_user.id:
        return error_response("FORBIDDEN", "Not authorized to access this AI session", 403)

    messages = AIMessage.query.filter_by(session_id=session.id).order_by(AIMessage.id.asc()).all()
    serialized = []
    for m in messages:
        evs = AIResponseEvidence.query.filter_by(message_id=m.id).all()
        serialized.append(
            {
                "id": m.id,
                "role": m.role,
                "content": m.content,
                "provider_name": m.provider_name,
                "confirmed_facts": m.confirmed_facts,
                "hypotheses": m.hypotheses,
                "recommendations": m.recommendations,
                "evidences": [
                    {
                        "evidence_type": e.evidence_type,
                        "reference_id": e.reference_id,
                        "summary": e.summary,
                    }
                    for e in evs
                ],
                "created_at": m.created_at.isoformat() if m.created_at else None,
            }
        )
    return success_response(
        data={"session": {"id": session.id, "title": session.title}, "messages": serialized},
        status_code=200,
    )


@ai_bp.post("/assistant/chat")
@require_permissions("ai:write")
def assistant_chat():
    """Query the evidence-grounded AI Security Assistant."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = AIChatSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    if data.get("incident_id") is not None:
        inc = db.session.get(SecurityIncident, data["incident_id"])
        if not inc:
            return error_response("NOT_FOUND", "Incident not found", 404)
        if not user_can_access_incident(g.current_user, inc):
            return error_response("FORBIDDEN", "Not authorized for this incident", 403)

    try:
        session, msg, ev_rows = answer_security_query(
            user=g.current_user,
            prompt=data["prompt"],
            session_id=data.get("session_id"),
            incident_id=data.get("incident_id"),
            alert_id=data.get("alert_id"),
        )
    except PermissionError as exc:
        return error_response("FORBIDDEN", str(exc), 403)

    return success_response(
        data={
            "session_id": session.id,
            "message": {
                "id": msg.id,
                "role": msg.role,
                "content": msg.content,
                "provider_name": msg.provider_name,
                "confirmed_facts": msg.confirmed_facts,
                "hypotheses": msg.hypotheses,
                "recommendations": msg.recommendations,
                "evidences": [
                    {
                        "evidence_type": e.evidence_type,
                        "reference_id": e.reference_id,
                        "summary": e.summary,
                    }
                    for e in ev_rows
                ],
            },
        },
        status_code=200,
    )


@ai_bp.post("/assistant/summarize-incident/<int:incident_id>")
@require_permissions("ai:write")
def summarize_incident_endpoint(incident_id: int):
    """Generate an evidence-grounded summary and defensive guidance for an incident."""
    inc = db.session.get(SecurityIncident, incident_id)
    if not inc:
        return error_response("NOT_FOUND", "Incident not found", 404)
    if not user_can_access_incident(g.current_user, inc):
        return error_response("FORBIDDEN", "Not authorized for this incident", 403)

    session, msg, ev_rows = answer_security_query(
        user=g.current_user,
        prompt=f"Summarize incident {inc.incident_ref} and recommend defensive next steps.",
        incident_id=inc.id,
    )
    return success_response(
        data={
            "session_id": session.id,
            "summary": msg.content,
            "confirmed_facts": msg.confirmed_facts,
            "hypotheses": msg.hypotheses,
            "recommendations": msg.recommendations,
            "evidences": [
                {
                    "evidence_type": e.evidence_type,
                    "reference_id": e.reference_id,
                    "summary": e.summary,
                }
                for e in ev_rows
            ],
        },
        status_code=200,
    )
