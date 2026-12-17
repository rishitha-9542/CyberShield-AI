"""Log source management, batch validation, parsing, deduplication, and storage."""

import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Any

from flask import current_app

from app.extensions import db
from app.models.logs import (
    EventProcessingStatus,
    IngestionBatch,
    LogSource,
    ParsingError,
    SecurityEvent,
)
from app.parsers import ParserError, parser_registry
from app.services.audit_service import record_audit_event
from app.utils.security import hash_token

_ALLOWED_UPLOAD_EXTENSIONS = {".json", ".jsonl", ".log", ".txt"}
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9_.\-]")
_SENSITIVE_CONFIG_TOKENS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "secret_key",
    "private_key",
    "client_secret",
    "passphrase",
    "signing_key",
    "auth_key",
    "bearer",
    "connection_string",
    "dsn",
)


def _is_sensitive_key(key: str) -> bool:
    """Return True if a configuration key name indicates a secret or credential."""
    lowered = key.strip().lower()
    if lowered in ("key", "credential", "credentials", "auth"):
        return True
    if any(tok in lowered for tok in _SENSITIVE_CONFIG_TOKENS):
        return True
    return lowered.endswith(("_key", "_secret", "_token", "_password"))


def redact_config_secrets(value: Any) -> Any:
    """Recursively redact secrets inside nested config_json dictionaries and lists."""
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                if isinstance(v, (dict, list)):
                    redacted[key_str] = redact_config_secrets(v)
                else:
                    redacted[key_str] = "[REDACTED]"
            else:
                redacted[key_str] = redact_config_secrets(v)
        return redacted
    if isinstance(value, list):
        return [redact_config_secrets(item) for item in value]
    return value


def user_can_access_source(user: Any, source: LogSource, require_write: bool = False) -> bool:
    """Enforce admin, ownership, and role-based access policy for a LogSource."""
    user_roles = set(user.get_role_names())
    if "admin" in user_roles:
        return True
    if source.owner_id is not None and source.owner_id == user.id:
        return True
    if require_write:
        return False
    allowed = set(source.allowed_roles or [])
    return bool(user_roles.intersection(allowed))


def get_accessible_source_ids(user: Any) -> list[int] | None:
    """Return None for admin (unrestricted) or list of accessible LogSource IDs."""
    if "admin" in set(user.get_role_names()):
        return None
    sources = LogSource.query.all()
    return [s.id for s in sources if user_can_access_source(user, s, require_write=False)]


def serialize_log_source(source: LogSource) -> dict[str, Any]:
    """Serialize a LogSource safely with recursive config_json secret redaction."""
    return {
        "id": source.id,
        "name": source.name,
        "source_type": source.source_type,
        "parser_type": source.parser_type,
        "description": source.description,
        "owner_id": source.owner_id,
        "is_active": source.is_active,
        "connection_status": source.connection_status,
        "config_json": redact_config_secrets(source.config_json or {}),
        "allowed_roles": source.allowed_roles or [],
        "ingest_key_prefix": source.ingest_key_prefix,
        "last_seen_at": source.last_seen_at.isoformat() if source.last_seen_at else None,
        "created_at": source.created_at.isoformat() if source.created_at else None,
    }


def serialize_batch(batch: IngestionBatch) -> dict[str, Any]:
    """Serialize an IngestionBatch with pipeline status."""
    status_obj = batch.processing_status
    return {
        "id": batch.id,
        "batch_uuid": batch.batch_uuid,
        "source_id": batch.source_id,
        "submitted_by": batch.submitted_by,
        "ingest_mode": batch.ingest_mode,
        "idempotency_key": batch.idempotency_key,
        "status": batch.status,
        "total_records": batch.total_records,
        "parsed_records": batch.parsed_records,
        "duplicate_records": batch.duplicate_records,
        "failed_records": batch.failed_records,
        "original_filename": batch.original_filename,
        "error_summary": batch.error_summary,
        "pipeline_stage": status_obj.stage if status_obj else "received",
        "attempts": status_obj.attempts if status_obj else 0,
        "created_at": batch.created_at.isoformat() if batch.created_at else None,
        "completed_at": batch.completed_at.isoformat() if batch.completed_at else None,
    }


def serialize_security_event(event: SecurityEvent) -> dict[str, Any]:
    """Serialize a normalized SecurityEvent."""
    return {
        "id": event.id,
        "event_uuid": event.event_uuid,
        "batch_id": event.batch_id,
        "source_id": event.source_id,
        "event_hash": event.event_hash,
        "event_timestamp": event.event_timestamp.isoformat() if event.event_timestamp else None,
        "ingested_at": event.ingested_at.isoformat() if event.ingested_at else None,
        "hostname": event.hostname,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "username": event.username,
        "event_category": event.event_category,
        "event_action": event.event_action,
        "severity": event.severity,
        "protocol": event.protocol,
        "parser_name": event.parser_name,
        "parser_version": event.parser_version,
        "raw_event": event.raw_event,
        "parsed_attributes": event.parsed_attributes or {},
    }


def create_log_source(
    data: dict[str, Any], owner_id: int, actor_email: str
) -> tuple[dict[str, Any] | None, str | None]:
    """Create an authorized log source and issue a one-time ingestion key."""
    if LogSource.query.filter_by(name=data["name"].strip()).first():
        return None, "A log source with that name already exists"

    raw_key = f"cs_src_{secrets.token_urlsafe(24)}"
    source = LogSource(
        name=data["name"].strip(),
        source_type=data["source_type"],
        parser_type=data["parser_type"],
        description=data.get("description", "").strip(),
        owner_id=owner_id,
        is_active=True,
        connection_status="pending",
        config_json=data.get("config_json", {}),
        allowed_roles=data.get("allowed_roles", []),
        ingest_key_prefix=raw_key[:12],
        ingest_key_hash=hash_token(raw_key),
    )
    db.session.add(source)
    db.session.commit()

    record_audit_event(
        event_type="source.created",
        outcome="success",
        actor_id=owner_id,
        actor_email=actor_email,
        resource_type="log_source",
        resource_id=source.id,
        details={"name": source.name, "source_type": source.source_type},
    )
    result = serialize_log_source(source)
    result["ingest_key"] = raw_key
    return result, None


def sanitize_upload_filename(filename: str) -> tuple[str | None, str | None]:
    """Prevent path traversal and enforce allowed log file extensions."""
    if not filename:
        return None, "Filename is required"
    base = os.path.basename(filename.replace("\\", "/")).strip()
    if not base or base in (".", ".."):
        return None, "Invalid filename"
    _, ext = os.path.splitext(base.lower())
    if ext not in _ALLOWED_UPLOAD_EXTENSIONS:
        return None, f"Unsupported file extension '{ext}'. Allowed: .json, .jsonl, .log, .txt"
    safe_name = _SAFE_FILENAME_RE.sub("_", base)[:200]
    return safe_name, None


def parse_uploaded_file_records(raw_bytes: bytes, ext: str) -> tuple[list[Any] | None, str | None]:
    """Decode uploaded bytes safely into raw event records without executing anything."""
    max_bytes = current_app.config["MAX_LOG_UPLOAD_BYTES"]
    if len(raw_bytes) == 0:
        return None, "Uploaded file is empty"
    if len(raw_bytes) > max_bytes:
        return None, f"Uploaded file exceeds maximum allowed size of {max_bytes} bytes"

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None, "Uploaded file must be valid UTF-8 text"

    if ext == ".json":
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                records = parsed
            elif isinstance(parsed, dict):
                records = [parsed]
            else:
                return None, "JSON file must contain an object or array of objects"
        except json.JSONDecodeError:
            records = [line for line in text.splitlines() if line.strip()]
    else:
        records = [line for line in text.splitlines() if line.strip()]

    if not records:
        return None, "No log records found in uploaded file"
    return records, None


def create_ingestion_batch(
    source: LogSource,
    records: list[Any],
    ingest_mode: str,
    submitted_by: int | None,
    idempotency_key: str | None = None,
    original_filename: str | None = None,
) -> tuple[IngestionBatch | None, bool, tuple[str, str, int] | None]:
    """
    Validate batch limits and idempotency, then persist a pending IngestionBatch.

    Returns (batch, is_duplicate_batch, error_tuple).
    """
    if not source.is_active:
        return None, False, ("SOURCE_INACTIVE", "Log source is deactivated", 403)

    max_events = current_app.config["MAX_BATCH_EVENTS"]
    if len(records) > max_events:
        return (
            None,
            False,
            ("BATCH_TOO_LARGE", f"Batch exceeds maximum of {max_events} events", 400),
        )

    if idempotency_key:
        existing = IngestionBatch.query.filter_by(
            source_id=source.id, idempotency_key=idempotency_key
        ).first()
        if existing:
            return existing, True, None

    batch = IngestionBatch(
        source_id=source.id,
        submitted_by=submitted_by,
        ingest_mode=ingest_mode,
        idempotency_key=idempotency_key,
        status="pending",
        total_records=len(records),
        original_filename=original_filename,
        raw_payload_json=records,
    )
    db.session.add(batch)
    db.session.flush()

    db.session.add(
        EventProcessingStatus(
            batch_id=batch.id,
            stage="validated",
            attempts=0,
        )
    )
    db.session.commit()
    return batch, False, None


def _compute_event_hash(source_id: int, raw_event: str) -> str:
    """Compute deterministic SHA-256 deduplication hash per source."""
    payload = f"{source_id}:{raw_event}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def process_ingestion_batch(batch_id: int) -> IngestionBatch:
    """Execute pipeline: Parse -> Normalize -> Deduplicate -> Bulk Store -> Report."""
    batch = db.session.get(IngestionBatch, batch_id)
    if not batch:
        raise ValueError(f"IngestionBatch {batch_id} not found")

    source = db.session.get(LogSource, batch.source_id)
    status_rec = batch.processing_status or EventProcessingStatus(batch_id=batch.id)
    status_rec.attempts += 1
    status_rec.stage = "parsing"
    batch.status = "processing"
    db.session.commit()

    records = batch.raw_payload_json or []
    parser = parser_registry.get(source.parser_type)

    parsed_candidates: list[tuple[str, Any]] = []
    errors_to_insert: list[ParsingError] = []

    for idx, raw_rec in enumerate(records):
        try:
            normalized = parser.parse(raw_rec)
            ev_hash = _compute_event_hash(source.id, normalized.raw_event)
            parsed_candidates.append((ev_hash, normalized))
        except ParserError as exc:
            errors_to_insert.append(
                ParsingError(
                    batch_id=batch.id,
                    source_id=source.id,
                    record_index=idx,
                    parser_name=parser.name,
                    error_code=exc.code,
                    error_message=exc.message,
                    raw_record=(
                        json.dumps(raw_rec, default=str)
                        if not isinstance(raw_rec, str)
                        else raw_rec
                    ),
                )
            )
        except Exception as exc:  # pragma: no cover - defensive catch
            errors_to_insert.append(
                ParsingError(
                    batch_id=batch.id,
                    source_id=source.id,
                    record_index=idx,
                    parser_name=parser.name,
                    error_code="UNEXPECTED_PARSER_ERROR",
                    error_message=str(exc),
                    raw_record=str(raw_rec),
                )
            )

    status_rec.stage = "deduplicating"
    candidate_hashes = [h for h, _ in parsed_candidates]
    existing_hashes: set[str] = set()
    if candidate_hashes:
        rows = (
            db.session.query(SecurityEvent.event_hash)
            .filter(
                SecurityEvent.source_id == source.id,
                SecurityEvent.event_hash.in_(candidate_hashes),
            )
            .all()
        )
        existing_hashes = {r[0] for r in rows}

    seen_in_batch: set[str] = set()
    events_to_insert: list[SecurityEvent] = []
    duplicate_count = 0
    now = datetime.now(timezone.utc)

    for ev_hash, norm in parsed_candidates:
        if ev_hash in existing_hashes or ev_hash in seen_in_batch:
            duplicate_count += 1
            continue
        seen_in_batch.add(ev_hash)
        events_to_insert.append(
            SecurityEvent(
                batch_id=batch.id,
                source_id=source.id,
                event_hash=ev_hash,
                event_timestamp=norm.event_timestamp,
                ingested_at=now,
                hostname=norm.hostname,
                source_ip=norm.source_ip,
                destination_ip=norm.destination_ip,
                username=norm.username,
                event_category=norm.event_category,
                event_action=norm.event_action,
                severity=norm.severity,
                protocol=norm.protocol,
                parser_name=norm.parser_name,
                parser_version=norm.parser_version,
                raw_event=norm.raw_event,
                parsed_attributes=norm.parsed_attributes,
            )
        )

    if events_to_insert:
        db.session.bulk_save_objects(events_to_insert)
    if errors_to_insert:
        db.session.bulk_save_objects(errors_to_insert)

    batch.parsed_records = len(events_to_insert)
    batch.duplicate_records = duplicate_count
    batch.failed_records = len(errors_to_insert)
    batch.completed_at = now
    if errors_to_insert and not events_to_insert and duplicate_count == 0:
        batch.status = "failed"
        batch.error_summary = f"All {len(errors_to_insert)} records failed parsing"
    elif errors_to_insert:
        batch.status = "completed_with_errors"
        batch.error_summary = f"{len(errors_to_insert)} record(s) failed parsing"
    else:
        batch.status = "completed"
        batch.error_summary = None

    status_rec.stage = "stored" if batch.status != "failed" else "failed"
    source.last_seen_at = now
    source.connection_status = "healthy" if batch.status != "failed" else "degraded"
    db.session.commit()
    return batch
