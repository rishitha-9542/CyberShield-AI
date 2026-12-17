"""REST API endpoints for enterprise integrations, signed webhooks, and enterprise dashboard."""

from flask import Blueprint, g, request

from app.services.integration_service import (
    create_integration,
    create_webhook_subscription,
    get_enterprise_dashboard,
    list_integrations,
    list_webhooks,
    serialize_integration,
    trigger_integration_sync,
    verify_and_ingest_webhook,
)
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

integrations_bp = Blueprint("integrations", __name__)


@integrations_bp.route("/enterprise/dashboard", methods=["GET"])
@require_permissions("vuln:read")
def enterprise_dashboard_endpoint():
    return success_response(get_enterprise_dashboard(g.current_user))


@integrations_bp.route("/integrations", methods=["GET"])
@require_permissions("integrations:read")
def list_integrations_endpoint():
    return success_response({"items": list_integrations(g.current_user)})


@integrations_bp.route("/integrations", methods=["POST"])
@require_permissions("integrations:admin")
def create_integration_endpoint():
    payload = request.get_json(silent=True) or {}
    try:
        cfg = create_integration(payload, g.current_user)
        return success_response(serialize_integration(cfg), status_code=201)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@integrations_bp.route("/integrations/<int:integration_id>/sync", methods=["POST"])
@require_permissions("integrations:write")
def sync_integration_endpoint(integration_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        exe = trigger_integration_sync(
            integration_id, g.current_user, simulate_failure=bool(payload.get("simulate_failure"))
        )
        return success_response(
            {
                "id": exe.id,
                "integration_id": exe.integration_id,
                "status": exe.status,
                "attempt_number": exe.attempt_number,
                "response_code": exe.response_code,
            }
        )
    except LookupError as exc:
        return error_response(str(exc), "NOT_FOUND", 404)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)


@integrations_bp.route("/integrations/webhooks", methods=["GET"])
@require_permissions("integrations:read")
def list_webhooks_endpoint():
    return success_response({"items": list_webhooks(g.current_user)})


@integrations_bp.route("/integrations/webhooks", methods=["POST"])
@require_permissions("integrations:write")
def create_webhook_endpoint():
    payload = request.get_json(silent=True) or {}
    try:
        sub, raw_secret = create_webhook_subscription(payload, g.current_user)
        return success_response(
            {
                "id": sub.id,
                "name": sub.name,
                "target_url": sub.target_url,
                "event_types": sub.event_types,
                "signing_secret_once": raw_secret,
            },
            status_code=201,
        )
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)


@integrations_bp.route("/integrations/webhooks/<int:sub_id>/receive", methods=["POST"])
def receive_webhook_endpoint(sub_id: int):
    """Receive and verify HMAC-signed webhook payload with replay protection."""
    sig = request.headers.get("X-CyberShield-Signature", "")
    delivery_id = request.headers.get("X-CyberShield-Delivery", "")
    try:
        result = verify_and_ingest_webhook(sub_id, request.get_data() or b"", sig, delivery_id)
        return success_response(result, status_code=200)
    except LookupError as exc:
        return error_response(str(exc), "NOT_FOUND", 404)
    except PermissionError as exc:
        return error_response(str(exc), "FORBIDDEN", 403)
    except FileExistsError as exc:
        return error_response(str(exc), "DUPLICATE_DELIVERY", 409)
    except ValueError as exc:
        return error_response(str(exc), "VALIDATION_ERROR", 400)
