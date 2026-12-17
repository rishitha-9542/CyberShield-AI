"""REST API endpoints for enterprise integrations, signed webhooks, and enterprise dashboard."""

from flask import Blueprint, g, request

from app.extensions import db
from app.models.background import BackgroundTaskRun
from app.models.integration import WebhookSubscription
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
from app.tasks.reliability_tasks import (
    deliver_webhook_http,
    execute_with_idempotency,
    get_worker_health_status,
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


@integrations_bp.route("/integrations/tasks/runs", methods=["GET"])
@require_permissions("integrations:read")
def list_background_task_runs():
    runs = BackgroundTaskRun.query.order_by(BackgroundTaskRun.id.desc()).limit(50).all()
    return success_response(
        {
            "items": [
                {
                    "id": r.id,
                    "task_name": r.task_name,
                    "idempotency_key": r.idempotency_key,
                    "status": r.status,
                    "attempts": r.attempts,
                    "max_retries": r.max_retries,
                    "error_message": r.error_message,
                    "next_retry_at": r.next_retry_at.isoformat() if r.next_retry_at else None,
                    "completed_at": r.completed_at.isoformat() if r.completed_at else None,
                }
                for r in runs
            ]
        }
    )


@integrations_bp.route("/integrations/workers/health", methods=["GET"])
@require_permissions("integrations:read")
def worker_health_endpoint():
    return success_response(get_worker_health_status())


@integrations_bp.route("/integrations/webhooks/<int:sub_id>/deliver", methods=["POST"])
@require_permissions("integrations:write")
def deliver_webhook_endpoint(sub_id: int):
    sub = db.session.get(WebhookSubscription, sub_id)
    if not sub:
        return error_response("Webhook subscription not found", "NOT_FOUND", 404)
    payload = request.get_json(silent=True) or {}
    delivery_id = str(payload.get("delivery_id") or f"dlv-{sub_id}-{g.current_user.id}")
    res = execute_with_idempotency(
        task_name="webhook.deliver",
        idempotency_key=f"webhook:{sub_id}:{delivery_id}",
        fn=lambda: deliver_webhook_http(sub, payload.get("event") or {}, delivery_id),
        max_retries=int(payload.get("max_retries", 3)),
    )
    return success_response(res, status_code=200)
