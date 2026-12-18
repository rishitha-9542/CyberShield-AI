"""Threat Intelligence feed parsing, IOC normalization, SSRF-safe validation, and matching."""

import csv
from datetime import datetime, timedelta, timezone
import io
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse
import urllib.request

from app.extensions import db
from app.models.logs import SecurityEvent
from app.models.threat_intel import ThreatIndicator, ThreatIndicatorMatch, ThreatIntelFeed
from app.services.audit_service import record_audit_event
from app.utils.security import encrypt_mfa_secret, hash_token

_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,24}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_STIX_PATTERN_RE = re.compile(
    r"\[(?P<obj>ipv4-addr|ipv6-addr|domain-name|url|file):[^\]]*=\s*'(?P<val>[^']+)'\]"
)


def validate_safe_feed_url(url: str | None) -> tuple[bool, str]:
    """Validate external feed URL and block private/loopback/link-local SSRF targets."""
    if not url:
        return True, ""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("https", "http"):
        return False, "Feed URL must use http or https scheme"
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain"):
        return False, "Feed URL cannot target localhost"
    try:
        ip_obj = ipaddress.ip_address(host)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
        ):
            return False, "Feed URL cannot target private, loopback, or reserved IP ranges"
    except ValueError:
        pass
    return True, ""


def normalize_ioc(ioc_type: str, raw_value: str) -> tuple[str | None, str | None]:
    """Validate and normalize an IOC value; return (normalized_value, error_message)."""
    val = raw_value.strip()
    kind = ioc_type.strip().lower()
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(val)), None
        except ValueError:
            return None, f"Invalid IP address IOC: {val!r}"
    if kind == "domain":
        lowered = val.lower().rstrip(".")
        if not _DOMAIN_RE.match(lowered):
            return None, f"Invalid domain IOC: {val!r}"
        return lowered, None
    if kind == "url":
        parsed = urlparse(val)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return None, f"Invalid URL IOC: {val!r}"
        return val, None
    if kind == "sha256":
        if not _SHA256_RE.match(val):
            return None, "Invalid SHA-256 hash IOC"
        return val.lower(), None
    if kind == "md5":
        if not _MD5_RE.match(val):
            return None, "Invalid MD5 hash IOC"
        return val.lower(), None
    return None, f"Unsupported IOC type: {ioc_type}"


def upsert_indicator(
    ioc_type: str,
    raw_value: str,
    confidence: int = 75,
    severity: str = "medium",
    source_name: str = "manual",
    feed_id: int | None = None,
    tags: list[str] | None = None,
    expires_in_days: int | None = 30,
) -> tuple[ThreatIndicator | None, str | None]:
    """Validate, normalize, and deduplicate an IOC into threat_indicators."""
    normalized, err = normalize_ioc(ioc_type, raw_value)
    if err or not normalized:
        return None, err

    val_hash = hash_token(normalized)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=expires_in_days) if expires_in_days else None

    existing = ThreatIndicator.query.filter_by(ioc_type=ioc_type, value_hash=val_hash).first()
    if existing:
        existing.last_seen_at = now
        existing.confidence = max(existing.confidence, confidence)
        existing.is_active = True
        if expires_at:
            existing.expires_at = expires_at
        db.session.commit()
        return existing, None

    ind = ThreatIndicator(
        feed_id=feed_id,
        ioc_type=ioc_type,
        value=normalized,
        value_hash=val_hash,
        confidence=confidence,
        severity=severity,
        source_name=source_name,
        tags=tags or [],
        is_active=True,
        first_seen_at=now,
        last_seen_at=now,
        expires_at=expires_at,
    )
    db.session.add(ind)
    db.session.commit()
    return ind, None


def _parse_stix2_indicators(payload: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for obj in payload.get("objects") or []:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern") or "")
        match = _STIX_PATTERN_RE.search(pattern)
        if not match:
            continue
        stix_type = match.group("obj")
        val = match.group("val")
        ioc_type = (
            "ip"
            if stix_type in ("ipv4-addr", "ipv6-addr")
            else (
                "domain"
                if stix_type == "domain-name"
                else ("url" if stix_type == "url" else "sha256")
            )
        )
        items.append(
            {
                "ioc_type": ioc_type,
                "value": val,
                "confidence": int(obj.get("confidence", 75)),
                "tags": obj.get("labels") or [],
            }
        )
    return items


def sync_threat_feed(
    feed: ThreatIntelFeed,
    raw_content: str | None = None,
    actor_id: int | None = None,
    actor_email: str | None = None,
) -> dict[str, Any]:
    """Synchronize indicators from STIX2, JSON, or CSV content safely."""
    now = datetime.now(timezone.utc)
    if raw_content is None:
        if not feed.feed_url:
            raise ValueError("Feed has no feed_url and no raw_content was provided")
        ok, msg = validate_safe_feed_url(feed.feed_url)
        if not ok:
            raise ValueError(msg)
        req = urllib.request.Request(feed.feed_url, headers={"User-Agent": "CyberShield-AI/1.0"})
        with urllib.request.urlopen(
            req, timeout=10
        ) as resp:  # nosec B310 - scheme/SSRF validated above
            raw_content = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")

    parsed_items: list[dict[str, Any]] = []
    if feed.feed_format == "stix2":
        data = json.loads(raw_content)
        parsed_items = _parse_stix2_indicators(data)
    elif feed.feed_format == "json":
        data = json.loads(raw_content)
        if isinstance(data, list):
            parsed_items = [d for d in data if isinstance(d, dict)]
    elif feed.feed_format == "csv":
        reader = csv.DictReader(io.StringIO(raw_content))
        parsed_items = [dict(row) for row in reader]

    imported = 0
    rejected = 0
    for item in parsed_items:
        ind, err = upsert_indicator(
            ioc_type=str(item.get("ioc_type", "")),
            raw_value=str(item.get("value", "")),
            confidence=int(item.get("confidence", 75)),
            severity=str(item.get("severity", "medium")),
            source_name=feed.name,
            feed_id=feed.id,
            tags=item.get("tags") if isinstance(item.get("tags"), list) else [],
        )
        if ind and not err:
            imported += 1
        else:
            rejected += 1

    feed.last_synced_at = now
    feed.last_sync_status = "success"
    feed.last_sync_error = None
    db.session.commit()

    record_audit_event(
        event_type="threat_intel.feed.synced",
        outcome="success",
        actor_id=actor_id,
        actor_email=actor_email,
        resource_type="threat_intel_feed",
        resource_id=feed.id,
        details={"imported": imported, "rejected": rejected},
    )
    return {"imported": imported, "rejected": rejected}


def match_iocs_against_events(
    source_id: int | None = None,
    limit: int = 500,
) -> dict[str, int]:
    """Match active non-expired IOCs against normalized SecurityEvent records."""
    now = datetime.now(timezone.utc)
    indicators = ThreatIndicator.query.filter(
        ThreatIndicator.is_active.is_(True),
        (ThreatIndicator.expires_at.is_(None)) | (ThreatIndicator.expires_at > now),
    ).all()
    if not indicators:
        return {"events_scanned": 0, "matches_created": 0}

    ip_map = {ind.value: ind for ind in indicators if ind.ioc_type == "ip"}
    text_indicators = [
        ind for ind in indicators if ind.ioc_type in ("domain", "url", "sha256", "md5")
    ]

    ev_q = SecurityEvent.query.order_by(SecurityEvent.id.desc())
    if source_id is not None:
        ev_q = ev_q.filter(SecurityEvent.source_id == source_id)
    events = ev_q.limit(limit).all()

    matches_created = 0
    for ev in events:
        hits: list[tuple[ThreatIndicator, str, str]] = []
        if ev.source_ip and ev.source_ip in ip_map:
            hits.append((ip_map[ev.source_ip], "source_ip", ev.source_ip))
        if ev.destination_ip and ev.destination_ip in ip_map:
            hits.append((ip_map[ev.destination_ip], "destination_ip", ev.destination_ip))

        raw_lower = (ev.raw_event or "").lower()
        for ind in text_indicators:
            if ind.value.lower() in raw_lower:
                hits.append((ind, "raw_event", ind.value))

        for ind, field, val in hits:
            if not ThreatIndicatorMatch.query.filter_by(
                indicator_id=ind.id, event_id=ev.id
            ).first():
                db.session.add(
                    ThreatIndicatorMatch(
                        indicator_id=ind.id,
                        event_id=ev.id,
                        source_id=ev.source_id,
                        matched_field=field,
                        matched_value=val,
                    )
                )
                matches_created += 1

    db.session.commit()
    return {"events_scanned": len(events), "matches_created": matches_created}


def serialize_feed(feed: ThreatIntelFeed) -> dict[str, Any]:
    """Serialize ThreatIntelFeed safely without exposing api_key_enc."""
    return {
        "id": feed.id,
        "name": feed.name,
        "feed_format": feed.feed_format,
        "feed_url": feed.feed_url,
        "description": feed.description,
        "has_api_key": bool(feed.api_key_enc),
        "is_enabled": feed.is_enabled,
        "last_synced_at": feed.last_synced_at.isoformat() if feed.last_synced_at else None,
        "last_sync_status": feed.last_sync_status,
        "last_sync_error": feed.last_sync_error,
        "created_at": feed.created_at.isoformat() if feed.created_at else None,
    }


def encrypt_feed_api_key(raw_key: str | None) -> bytes | None:
    """Encrypt optional feed API key using Fernet."""
    if not raw_key:
        return None
    return encrypt_mfa_secret(raw_key.strip())


def lookup_indicator(
    raw_value: str, accessible_source_ids: list[int] | None = None
) -> dict[str, Any]:
    """Look up an observable against active non-expired ThreatIndicators."""
    cleaned = (raw_value or "").strip().lower()
    if not cleaned:
        raise ValueError("value query parameter is required")
    val_hash = hash_token(cleaned)
    now = datetime.now(timezone.utc)

    ind = ThreatIndicator.query.filter_by(value_hash=val_hash, is_active=True).first()
    if not ind:
        return {"found": False, "value": cleaned, "indicator": None, "authorized_match_count": 0}
    exp = ind.expires_at
    if exp and exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp and exp <= now:
        return {"found": False, "value": cleaned, "indicator": None, "authorized_match_count": 0}

    match_q = ThreatIndicatorMatch.query.filter_by(indicator_id=ind.id)
    if accessible_source_ids is not None:
        match_q = (
            match_q.filter(ThreatIndicatorMatch.source_id.in_(accessible_source_ids))
            if accessible_source_ids
            else match_q.filter(ThreatIndicatorMatch.id == -1)
        )
    return {
        "found": True,
        "value": cleaned,
        "indicator": {
            "id": ind.id,
            "ioc_type": ind.ioc_type,
            "value": ind.value,
            "confidence": ind.confidence,
            "severity": ind.severity,
            "source_name": ind.source_name,
            "tags": ind.tags or [],
            "expires_at": ind.expires_at.isoformat() if ind.expires_at else None,
        },
        "authorized_match_count": match_q.count(),
    }


def bulk_import_indicators(items: list[dict[str, Any]], actor: Any) -> dict[str, Any]:
    """Validate, normalize, and bulk-import up to 500 IOC records."""
    if not isinstance(items, list) or not items:
        raise ValueError("items must be a non-empty list")
    if len(items) > 500:
        raise ValueError("Maximum 500 IOC items per bulk import")

    imported = 0
    errors: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append({"index": idx, "error": "Item must be an object"})
            continue
        ind, err = upsert_indicator(
            ioc_type=str(item.get("ioc_type") or ""),
            raw_value=str(item.get("value") or ""),
            confidence=int(item.get("confidence", 75)),
            severity=str(item.get("severity") or "medium").lower(),
            source_name=str(item.get("source_name") or "bulk_import"),
            tags=item.get("tags") or [],
            expires_in_days=item.get("expires_in_days", 30),
        )
        if err or not ind:
            errors.append({"index": idx, "value": item.get("value"), "error": err or "Invalid IOC"})
        else:
            imported += 1

    record_audit_event(
        event_type="threat_intel.ioc.bulk_imported",
        outcome="success",
        actor_id=actor.id,
        actor_email=actor.email,
        resource_type="threat_indicator",
        details={"imported": imported, "error_count": len(errors)},
    )
    return {"imported": imported, "error_count": len(errors), "errors": errors[:50]}


def expire_stale_indicators(actor: Any) -> dict[str, Any]:
    """Deactivate ThreatIndicators whose expires_at timestamp has passed."""
    now = datetime.now(timezone.utc)
    stale = ThreatIndicator.query.filter(
        ThreatIndicator.is_active.is_(True),
        ThreatIndicator.expires_at.isnot(None),
        ThreatIndicator.expires_at <= now,
    ).all()
    for ind in stale:
        ind.is_active = False
    db.session.commit()
    record_audit_event(
        event_type="threat_intel.iocs.expired",
        outcome="success",
        actor_id=actor.id,
        actor_email=actor.email,
        resource_type="threat_indicator",
        details={"expired_count": len(stale)},
    )
    return {"expired_count": len(stale)}
