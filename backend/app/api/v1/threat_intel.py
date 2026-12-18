"""Threat Intelligence feeds, IOC management, and matching REST API endpoints."""

import csv
import io
import json

from flask import Blueprint, Response, g, request
from marshmallow import ValidationError
from sqlalchemy import func

from app.extensions import db
from app.models.logs import LogSource
from app.models.threat_intel import ThreatIndicator, ThreatIndicatorMatch, ThreatIntelFeed
from app.schemas.threat_intel import (
    CreateFeedSchema,
    CreateIocSchema,
    MatchEventsSchema,
    SyncFeedPayloadSchema,
)
from app.services.audit_service import record_audit_event
from app.services.ingestion_service import get_accessible_source_ids, user_can_access_source
from app.services.threat_intel_service import (
    bulk_import_indicators,
    encrypt_feed_api_key,
    expire_stale_indicators,
    lookup_indicator,
    match_iocs_against_events,
    serialize_feed,
    upsert_indicator,
    validate_safe_feed_url,
)
from app.tasks.threat_intel_tasks import dispatch_feed_sync
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

ti_bp = Blueprint("threat_intel", __name__, url_prefix="/threat-intel")


def _serialize_ioc(ind: ThreatIndicator) -> dict:
    return {
        "id": ind.id,
        "indicator_uuid": ind.indicator_uuid,
        "feed_id": ind.feed_id,
        "ioc_type": ind.ioc_type,
        "value": ind.value,
        "confidence": ind.confidence,
        "severity": ind.severity,
        "source_name": ind.source_name,
        "tags": ind.tags or [],
        "is_active": ind.is_active,
        "first_seen_at": ind.first_seen_at.isoformat() if ind.first_seen_at else None,
        "last_seen_at": ind.last_seen_at.isoformat() if ind.last_seen_at else None,
        "expires_at": ind.expires_at.isoformat() if ind.expires_at else None,
    }


@ti_bp.get("/feeds")
@require_permissions("ti:read")
def list_feeds():
    """List configured Threat Intelligence feeds without exposing credentials."""
    feeds = ThreatIntelFeed.query.order_by(ThreatIntelFeed.id.desc()).all()
    return success_response(data={"feeds": [serialize_feed(f) for f in feeds]}, status_code=200)


@ti_bp.post("/feeds")
@require_permissions("ti:write")
def create_feed():
    """Configure a new Threat Intelligence feed with SSRF URL validation."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateFeedSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    ok_url, url_err = validate_safe_feed_url(data.get("feed_url"))
    if not ok_url:
        return error_response("INVALID_FEED_URL", url_err, 400)

    name = data["name"].strip()
    if ThreatIntelFeed.query.filter_by(name=name).first():
        return error_response("CONFLICT", "Feed with that name already exists", 409)

    feed = ThreatIntelFeed(
        name=name,
        feed_format=data["feed_format"],
        feed_url=data.get("feed_url"),
        description=data.get("description", "").strip(),
        api_key_enc=encrypt_feed_api_key(data.get("api_key")),
        is_enabled=data["is_enabled"],
        created_by=g.current_user.id,
    )
    db.session.add(feed)
    db.session.commit()

    record_audit_event(
        event_type="threat_intel.feed.created",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="threat_intel_feed",
        resource_id=feed.id,
        details={"name": feed.name, "format": feed.feed_format},
    )
    return success_response(data={"feed": serialize_feed(feed)}, status_code=201)


@ti_bp.post("/feeds/<int:feed_id>/sync")
@require_permissions("ti:write")
def sync_feed_endpoint(feed_id: int):
    """Synchronize indicators from a feed URL or supplied STIX2/JSON/CSV payload."""
    feed = db.session.get(ThreatIntelFeed, feed_id)
    if not feed:
        return error_response("NOT_FOUND", "Threat intelligence feed not found", 404)

    payload = request.get_json(silent=True) or {}
    try:
        data = SyncFeedPayloadSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    try:
        res = dispatch_feed_sync(
            feed=feed,
            raw_content=data.get("raw_content"),
            actor_id=g.current_user.id,
            actor_email=g.current_user.email,
        )
    except ValueError as exc:
        return error_response("SYNC_ERROR", str(exc), 400)
    return success_response(data={"sync": res, "feed": serialize_feed(feed)}, status_code=200)


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _build_filtered_iocs_query():
    """Build filter-applied ThreatIndicator query."""
    query = ThreatIndicator.query
    if ioc_type := request.args.get("ioc_type", type=str):
        query = query.filter(ThreatIndicator.ioc_type == ioc_type.lower())
    if search_q := request.args.get("q", type=str):
        query = query.filter(ThreatIndicator.value.ilike(f"%{search_q.strip()}%"))
    return query.order_by(ThreatIndicator.id.desc())


@ti_bp.get("/iocs")
@require_permissions("ti:read")
def list_iocs():
    """List and search Indicators of Compromise."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    query = _build_filtered_iocs_query()

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return success_response(
        data={"iocs": [_serialize_ioc(i) for i in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@ti_bp.get("/iocs/export")
@require_permissions("ti:read")
def export_iocs():
    """Export Indicators of Compromise as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    iocs = _build_filtered_iocs_query().limit(limit).all()
    serialized = [_serialize_ioc(i) for i in iocs]

    record_audit_event(
        event_type="threat_intel.iocs.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="threat_indicator",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"iocs": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=threat-iocs.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "ioc_type", "value", "confidence", "severity", "source_name", "is_active"]
    )
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("ioc_type")),
                _safe_csv_cell(item.get("value")),
                _safe_csv_cell(item.get("confidence")),
                _safe_csv_cell(item.get("severity")),
                _safe_csv_cell(item.get("source_name")),
                _safe_csv_cell(item.get("is_active")),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=threat-iocs.csv"},
    )


@ti_bp.post("/iocs")
@require_permissions("ti:write")
def create_ioc():
    """Validate, normalize, and store an IOC."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateIocSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    ind, err = upsert_indicator(
        ioc_type=data["ioc_type"],
        raw_value=data["value"],
        confidence=data["confidence"],
        severity=data["severity"],
        source_name=data["source_name"],
        tags=data["tags"],
        expires_in_days=data.get("expires_in_days"),
    )
    if err or not ind:
        return error_response("INVALID_IOC", err or "Invalid IOC", 400)

    record_audit_event(
        event_type="threat_intel.ioc.upserted",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="threat_indicator",
        resource_id=ind.id,
        details={"ioc_type": ind.ioc_type},
    )
    return success_response(data={"ioc": _serialize_ioc(ind)}, status_code=201)


@ti_bp.post("/match")
@require_permissions("ti:write")
def run_ioc_matching():
    """Match active IOCs against authorized normalized SecurityEvent records."""
    payload = request.get_json(silent=True) or {}
    try:
        data = MatchEventsSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    source_id = data.get("source_id")
    if source_id is not None:
        src = db.session.get(LogSource, source_id)
        if not src:
            return error_response("NOT_FOUND", "Log source not found", 404)
        if not user_can_access_source(g.current_user, src, require_write=False):
            return error_response("FORBIDDEN", "Not authorized for this log source", 403)

    res = match_iocs_against_events(source_id=source_id, limit=data["limit"])
    return success_response(data=res, status_code=200)


@ti_bp.get("/matches")
@require_permissions("ti:read")
def list_ioc_matches():
    """List IOC matches scoped to user's accessible log sources."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))

    query = ThreatIndicatorMatch.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        query = query.filter(ThreatIndicatorMatch.source_id.in_(accessible_ids))

    pagination = query.order_by(ThreatIndicatorMatch.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    items = [
        {
            "id": m.id,
            "indicator_id": m.indicator_id,
            "event_id": m.event_id,
            "source_id": m.source_id,
            "matched_field": m.matched_field,
            "matched_value": m.matched_value,
            "matched_at": m.matched_at.isoformat() if m.matched_at else None,
        }
        for m in pagination.items
    ]
    return success_response(
        data={"matches": items},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


@ti_bp.get("/lookup")
@require_permissions("ti:read")
def lookup_ioc_endpoint():
    """Look up an observable value against active non-expired IOCs."""
    raw_value = request.args.get("value", "")
    accessible_ids = get_accessible_source_ids(g.current_user)
    try:
        res = lookup_indicator(raw_value, accessible_source_ids=accessible_ids)
        return success_response(data=res, status_code=200)
    except ValueError as exc:
        return error_response("VALIDATION_ERROR", str(exc), 400)


@ti_bp.post("/iocs/bulk")
@require_permissions("ti:write")
def bulk_import_iocs_endpoint():
    """Validate and bulk-import IOC records."""
    payload = request.get_json(silent=True) or {}
    items = payload.get("items") if isinstance(payload, dict) else payload
    try:
        res = bulk_import_indicators(items, g.current_user)
        return success_response(data=res, status_code=200)
    except ValueError as exc:
        return error_response("VALIDATION_ERROR", str(exc), 400)


@ti_bp.post("/iocs/expire")
@require_permissions("ti:write")
def expire_iocs_endpoint():
    """Deactivate expired ThreatIndicators."""
    res = expire_stale_indicators(g.current_user)
    return success_response(data=res, status_code=200)


@ti_bp.get("/summary")
@require_permissions("ti:read")
def threat_intel_summary_endpoint():
    """Return Threat Intelligence IOC, feed, and RBAC-scoped match coverage summary."""
    total_iocs = ThreatIndicator.query.count()
    active_iocs = ThreatIndicator.query.filter(ThreatIndicator.is_active.is_(True)).count()

    type_rows = (
        db.session.query(ThreatIndicator.ioc_type, func.count(ThreatIndicator.id))
        .filter(ThreatIndicator.is_active.is_(True))
        .group_by(ThreatIndicator.ioc_type)
        .all()
    )
    sev_rows = (
        db.session.query(ThreatIndicator.severity, func.count(ThreatIndicator.id))
        .filter(ThreatIndicator.is_active.is_(True))
        .group_by(ThreatIndicator.severity)
        .all()
    )

    total_feeds = ThreatIntelFeed.query.count()
    active_feeds = ThreatIntelFeed.query.filter(ThreatIntelFeed.is_enabled.is_(True)).count()

    match_query = ThreatIndicatorMatch.query
    accessible_ids = get_accessible_source_ids(g.current_user)
    if accessible_ids is not None:
        match_query = match_query.filter(ThreatIndicatorMatch.source_id.in_(accessible_ids))
    total_matches = match_query.count()

    return success_response(
        data={
            "total_iocs": total_iocs,
            "active_iocs": active_iocs,
            "inactive_iocs": total_iocs - active_iocs,
            "by_type": {t or "unknown": c for t, c in type_rows},
            "by_severity": {s or "unknown": c for s, c in sev_rows},
            "total_feeds": total_feeds,
            "active_feeds": active_feeds,
            "total_matches": total_matches,
        },
        status_code=200,
    )
