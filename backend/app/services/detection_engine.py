"""Deterministic, safe rule evaluation, threshold, and correlation engine."""

import hashlib
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.detection import DetectionResult, DetectionRule
from app.models.logs import SecurityEvent
from app.services.alert_service import create_or_update_alert_from_detection
from app.services.rule_seed import seed_default_detection_rules

logger = logging.getLogger(__name__)


def _eval_predicate(event: SecurityEvent, cond: dict[str, Any]) -> bool:
    """Safely evaluate a single field predicate against a SecurityEvent (no eval)."""
    field = cond.get("field", "")
    op = cond.get("operator", "")
    expected = cond.get("value")
    actual = getattr(event, field, None)

    if op == "eq":
        return actual == expected
    if op == "neq":
        return actual != expected
    if op == "in":
        return isinstance(expected, list) and actual in expected
    if op == "not_in":
        return isinstance(expected, list) and actual not in expected
    if actual is None:
        return False

    actual_str = str(actual)
    expected_str = str(expected)
    if op == "contains":
        return expected_str in actual_str
    if op == "icontains":
        return expected_str.lower() in actual_str.lower()
    if op == "startswith":
        return actual_str.startswith(expected_str)
    if op == "regex":
        try:
            return bool(re.search(expected_str, actual_str))
        except re.error:
            return False
    return False


def event_matches_conditions(event: SecurityEvent, condition_json: dict[str, Any]) -> bool:
    """Evaluate AND/OR predicate list against a SecurityEvent."""
    conditions = condition_json.get("conditions") or []
    if not conditions:
        return False
    logic = str(condition_json.get("logic", "AND")).upper()
    results = [_eval_predicate(event, c) for c in conditions]
    return all(results) if logic == "AND" else any(results)


def _group_key_for_event(event: SecurityEvent, group_by: list[str]) -> str:
    parts = [f"{field}={getattr(event, field, None) or 'none'}" for field in group_by]
    return "|".join(parts) if parts else f"event={event.id}"


def _make_dedup_hash(rule_id: int, scope_key: str) -> str:
    return hashlib.sha256(f"{rule_id}:{scope_key}".encode("utf-8")).hexdigest()


def _record_detection_and_alert(
    rule: DetectionRule,
    primary_event: SecurityEvent,
    related_event_ids: list[int],
    dedup_scope: str,
    evidence: dict[str, Any],
) -> bool:
    """Persist DetectionResult idempotently and generate/deduplicate Alert."""
    dedup_hash = _make_dedup_hash(rule.id, dedup_scope)
    if DetectionResult.query.filter_by(rule_id=rule.id, dedup_hash=dedup_hash).first():
        return False

    result = DetectionResult(
        rule_id=rule.id,
        event_id=primary_event.id,
        source_id=primary_event.source_id,
        batch_id=primary_event.batch_id,
        dedup_hash=dedup_hash,
        status="matched",
        evidence_json=evidence,
    )
    try:
        db.session.add(result)
        db.session.flush()
    except IntegrityError:
        db.session.rollback()
        return False

    create_or_update_alert_from_detection(
        rule=rule,
        primary_event=primary_event,
        related_event_ids=related_event_ids,
        evidence=evidence,
        group_key=dedup_scope,
    )
    db.session.commit()
    return True


def _ensure_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _evaluate_threshold_rule(rule: DetectionRule, event: SecurityEvent) -> bool:
    threshold_cfg = (rule.condition_json or {}).get("threshold") or {}
    count_needed = int(threshold_cfg.get("count", 5))
    window_minutes = int(threshold_cfg.get("window_minutes", 10))
    group_by = threshold_cfg.get("group_by") or ["source_ip"]

    ev_ts = _ensure_utc(event.event_timestamp)
    window_start = ev_ts - timedelta(minutes=window_minutes)

    query = SecurityEvent.query.filter(
        SecurityEvent.source_id == event.source_id,
        SecurityEvent.event_timestamp >= window_start,
        SecurityEvent.event_timestamp <= ev_ts,
    )
    for field in group_by:
        val = getattr(event, field, None)
        if val is None:
            return False
        query = query.filter(getattr(SecurityEvent, field) == val)

    candidates = query.order_by(SecurityEvent.event_timestamp.asc()).all()
    matched = [c for c in candidates if event_matches_conditions(c, rule.condition_json)]
    if len(matched) < count_needed:
        return False

    group_key = _group_key_for_event(event, group_by)
    window_bucket = int(ev_ts.timestamp() // (window_minutes * 60))
    dedup_scope = f"threshold:{group_key}:bucket={window_bucket}"

    evidence = {
        "rule_type": "threshold",
        "observed_count": len(matched),
        "threshold_count": count_needed,
        "window_minutes": window_minutes,
        "group_key": group_key,
        "matched_event_ids": [m.id for m in matched[-20:]],
    }
    return _record_detection_and_alert(
        rule=rule,
        primary_event=event,
        related_event_ids=[m.id for m in matched],
        dedup_scope=dedup_scope,
        evidence=evidence,
    )


def _evaluate_correlation_rule(rule: DetectionRule, event: SecurityEvent) -> bool:
    corr_cfg = (rule.condition_json or {}).get("correlation") or {}
    seq_actions = corr_cfg.get("sequence_actions") or []
    window_minutes = int(corr_cfg.get("window_minutes", 15))
    group_by = corr_cfg.get("group_by") or ["source_ip"]

    if len(seq_actions) < 2 or event.event_action != seq_actions[-1]:
        return False

    ev_ts = _ensure_utc(event.event_timestamp)
    window_start = ev_ts - timedelta(minutes=window_minutes)

    query = SecurityEvent.query.filter(
        SecurityEvent.source_id == event.source_id,
        SecurityEvent.event_timestamp >= window_start,
        SecurityEvent.event_timestamp <= ev_ts,
        SecurityEvent.event_action.in_(seq_actions),
    )
    for field in group_by:
        val = getattr(event, field, None)
        if val is None:
            return False
        query = query.filter(getattr(SecurityEvent, field) == val)

    window_events = query.order_by(
        SecurityEvent.event_timestamp.asc(), SecurityEvent.id.asc()
    ).all()
    seq_idx = 0
    matched_chain: list[SecurityEvent] = []
    for cand in window_events:
        if cand.event_action == seq_actions[seq_idx]:
            matched_chain.append(cand)
            seq_idx += 1
            if seq_idx == len(seq_actions):
                break

    if seq_idx < len(seq_actions):
        return False

    group_key = _group_key_for_event(event, group_by)
    window_bucket = int(ev_ts.timestamp() // (window_minutes * 60))
    dedup_scope = f"correlation:{group_key}:bucket={window_bucket}"
    evidence = {
        "rule_type": "correlation",
        "sequence_actions": seq_actions,
        "window_minutes": window_minutes,
        "group_key": group_key,
        "correlated_event_ids": [e.id for e in matched_chain],
    }
    return _record_detection_and_alert(
        rule=rule,
        primary_event=event,
        related_event_ids=[e.id for e in matched_chain],
        dedup_scope=dedup_scope,
        evidence=evidence,
    )


def evaluate_events_for_batch(batch_id: int) -> dict[str, int]:
    """Evaluate all enabled detection rules against events in a batch."""
    seed_default_detection_rules()
    rules = DetectionRule.query.filter_by(is_enabled=True).all()
    events = (
        SecurityEvent.query.filter_by(batch_id=batch_id)
        .order_by(SecurityEvent.event_timestamp.asc(), SecurityEvent.id.asc())
        .all()
    )

    matches = 0
    for event in events:
        for rule in rules:
            try:
                if not event_matches_conditions(event, rule.condition_json or {}):
                    continue
                if rule.rule_type == "match":
                    group_key = f"event={event.id}"
                    evidence = {
                        "rule_type": "match",
                        "observed": {
                            "event_category": event.event_category,
                            "event_action": event.event_action,
                            "severity": event.severity,
                            "source_ip": event.source_ip,
                            "hostname": event.hostname,
                            "username": event.username,
                        },
                    }
                    if _record_detection_and_alert(
                        rule=rule,
                        primary_event=event,
                        related_event_ids=[event.id],
                        dedup_scope=group_key,
                        evidence=evidence,
                    ):
                        matches += 1
                elif rule.rule_type == "threshold":
                    if _evaluate_threshold_rule(rule, event):
                        matches += 1
                elif rule.rule_type == "correlation":
                    if _evaluate_correlation_rule(rule, event):
                        matches += 1
            except Exception as exc:  # pragma: no cover - defensive isolation
                logger.warning("Rule %s evaluation failed on event %s: %s", rule.id, event.id, exc)
                db.session.rollback()

    return {"events_evaluated": len(events), "rules_evaluated": len(rules), "detections": matches}


def simulate_rule_conditions(
    condition_json: dict[str, Any],
    accessible_source_ids: list[int] | None,
    source_id: int | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Dry-run a validated rule definition against recent authorized SecurityEvents."""
    capped_limit = min(200, max(1, int(limit)))
    query = SecurityEvent.query
    if accessible_source_ids is not None:
        if source_id is not None and source_id not in accessible_source_ids:
            raise PermissionError("Not authorized to simulate against the specified log source")
        if not accessible_source_ids:
            return {
                "dry_run": True,
                "evaluated_count": 0,
                "matched_count": 0,
                "matched_events": [],
            }
        query = query.filter(SecurityEvent.source_id.in_(accessible_source_ids))
    if source_id is not None:
        query = query.filter(SecurityEvent.source_id == source_id)

    events = query.order_by(SecurityEvent.event_timestamp.desc()).limit(capped_limit).all()
    matched = [ev for ev in events if event_matches_conditions(ev, condition_json)]
    return {
        "dry_run": True,
        "evaluated_count": len(events),
        "matched_count": len(matched),
        "matched_events": [
            {
                "id": ev.id,
                "event_uuid": ev.event_uuid,
                "source_id": ev.source_id,
                "event_timestamp": ev.event_timestamp.isoformat() if ev.event_timestamp else None,
                "hostname": ev.hostname,
                "source_ip": ev.source_ip,
                "username": ev.username,
                "event_category": ev.event_category,
                "event_action": ev.event_action,
                "severity": ev.severity,
            }
            for ev in matched[:50]
        ],
    }


def get_mitre_attack_coverage() -> dict[str, Any]:
    """Aggregate enabled and total detection rules across MITRE ATT&CK tactics and techniques."""
    seed_default_detection_rules()
    rules = DetectionRule.query.all()
    tactics: dict[str, dict[str, Any]] = {}
    for rule in rules:
        tactic = rule.mitre_tactic or "Unmapped"
        entry = tactics.setdefault(
            tactic,
            {"tactic": tactic, "total_rules": 0, "enabled_rules": 0, "techniques": set()},
        )
        entry["total_rules"] += 1
        if rule.is_enabled:
            entry["enabled_rules"] += 1
        if rule.mitre_technique:
            entry["techniques"].add(rule.mitre_technique)

    formatted = [
        {
            "tactic": v["tactic"],
            "total_rules": v["total_rules"],
            "enabled_rules": v["enabled_rules"],
            "techniques": sorted(v["techniques"]),
        }
        for v in sorted(tactics.values(), key=lambda x: x["tactic"])
    ]
    return {
        "total_rules": len(rules),
        "enabled_rules": sum(1 for r in rules if r.is_enabled),
        "tactics": formatted,
    }
