"""REST API endpoints for enterprise integrations, signed webhooks, and enterprise dashboard."""

import csv
import io
import json

from flask import Blueprint, Response, g, request

from app.extensions import db
from app.models.background import BackgroundTaskRun
from app.models.integration import WebhookSubscription
from app.services.audit_service import record_audit_event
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


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


@integrations_bp.route("/integrations/export", methods=["GET"])
@require_permissions("integrations:read")
def export_integrations_endpoint():
    """Export authorized enterprise integrations (secrets redacted) as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("format must be csv or json", "VALIDATION_ERROR", 400)

    items = list_integrations(g.current_user)
    record_audit_event(
        event_type="integrations.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="integration_config",
        details={"format": export_format, "count": len(items)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"items": items, "count": len(items)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=integrations.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "name",
            "integration_type",
            "endpoint_url",
            "is_active",
            "health_status",
            "retry_count",
            "last_synced_at",
        ]
    )
    for item in items:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("name")),
                _safe_csv_cell(item.get("integration_type")),
                _safe_csv_cell(item.get("endpoint_url")),
                _safe_csv_cell(item.get("is_active")),
                _safe_csv_cell(item.get("health_status")),
                _safe_csv_cell(item.get("retry_count")),
                _safe_csv_cell(item.get("last_synced_at")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=integrations.csv"},
    )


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
