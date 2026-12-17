"""Cross-source correlation, Threat Intel + ML enrichment, and risk update service."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any

from app.extensions import db
from app.models.correlation import CorrelationEvidence, CorrelationGroup, CorrelationRule
from app.models.logs import SecurityEvent
from app.models.ml import AnomalyDetectionResult
from app.models.threat_intel import ThreatIndicatorMatch
from app.services.ingestion_service import get_accessible_source_ids

DEFAULT_CORRELATION_RULES = [
    {
        "name": "Cross-Source IP Activity",
        "description": (
            "Correlates events sharing the same source_ip across multiple authorized sources."
        ),
        "group_by_field": "source_ip",
        "window_minutes": 60,
        "min_distinct_sources": 2,
        "min_events": 2,
        "severity": "high",
    },
    {
        "name": "Cross-Source Account Activity",
        "description": (
            "Correlates events sharing the same username across multiple authorized sources."
        ),
        "group_by_field": "username",
        "window_minutes": 60,
        "min_distinct_sources": 2,
        "min_events": 2,
        "severity": "high",
    },
]


def seed_default_correlation_rules() -> None:
    """Insert default cross-source correlation rules if absent."""
    changed = False
    for rule_def in DEFAULT_CORRELATION_RULES:
        if not CorrelationRule.query.filter_by(name=rule_def["name"]).first():
            db.session.add(CorrelationRule(is_system=True, is_enabled=True, **rule_def))
            changed = True
    if changed:
        db.session.commit()


def _ensure_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def run_cross_source_correlation(user: Any, window_hours: int = 24) -> dict[str, int]:
    """
    Correlate normalized events across authorized log sources and enrich with TI & ML.

    Idempotent: deduplicates by (rule_id, entity_field=entity_value, window_bucket).
    """
    seed_default_correlation_rules()
    accessible_ids = get_accessible_source_ids(user)
    rules = CorrelationRule.query.filter_by(is_enabled=True).all()
    if not rules:
        return {"groups_created": 0, "groups_updated": 0}

    cutoff = datetime.now(timezone.utc) - timedelta(hours=window_hours)
    ev_q = SecurityEvent.query.filter(SecurityEvent.event_timestamp >= cutoff)
    if accessible_ids is not None:
        ev_q = ev_q.filter(SecurityEvent.source_id.in_(accessible_ids))
    events = ev_q.order_by(SecurityEvent.event_timestamp.asc()).limit(2000).all()

    if not events:
        return {"groups_created": 0, "groups_updated": 0}

    groups_created = 0
    groups_updated = 0

    for rule in rules:
        buckets: dict[tuple[str, int], list[SecurityEvent]] = defaultdict(list)
        win_sec = rule.window_minutes * 60
        for ev in events:
            val = getattr(ev, rule.group_by_field, None)
            if not val:
                continue
            ts_utc = _ensure_utc(ev.event_timestamp)
            bucket = int(ts_utc.timestamp() // win_sec)
            buckets[(str(val), bucket)].append(ev)

        for (entity_val, bucket), grp_events in buckets.items():
            distinct_sources = sorted({e.source_id for e in grp_events})
            if (
                len(distinct_sources) < rule.min_distinct_sources
                or len(grp_events) < rule.min_events
            ):
                continue

            dedup_raw = f"{rule.id}:{rule.group_by_field}={entity_val}:b={bucket}".encode("utf-8")
            dedup_key = hashlib.sha256(dedup_raw).hexdigest()
            event_ids = [e.id for e in grp_events]

            # Threat Intel enrichment
            ti_matches = ThreatIndicatorMatch.query.filter(
                ThreatIndicatorMatch.event_id.in_(event_ids)
            ).all()
            # ML Anomaly enrichment
            ml_results = AnomalyDetectionResult.query.filter(
                AnomalyDetectionResult.event_id.in_(event_ids)
            ).all()
            max_anom = max((r.anomaly_score for r in ml_results), default=None)
            anom_flagged = sum(1 for r in ml_results if r.is_anomaly)

            base_risk = 45.0 if rule.severity in ("medium", "low") else 65.0
            if rule.severity == "critical":
                base_risk = 80.0
            enriched_risk = round(
                min(100.0, base_risk + (len(ti_matches) * 12.0) + (anom_flagged * 8.0)), 2
            )

            first_ts = _ensure_utc(grp_events[0].event_timestamp)
            last_ts = _ensure_utc(grp_events[-1].event_timestamp)
            explanation = (
                f"Observed {len(grp_events)} events sharing {rule.group_by_field}='{entity_val}' "
                f"across {len(distinct_sources)} authorized sources ({distinct_sources}). "
                f"Enrichment: {len(ti_matches)} IOC match(es), {anom_flagged} ML anomaly flag(s). "
                "Note: Correlation indicates temporal/attribute co-occurrence, "
                "not confirmed attack."
            )

            group = CorrelationGroup.query.filter_by(rule_id=rule.id, dedup_key=dedup_key).first()
            if group:
                group.source_ids = distinct_sources
                group.event_count = len(grp_events)
                group.ioc_match_count = len(ti_matches)
                group.max_anomaly_score = max_anom
                group.enriched_risk_score = enriched_risk
                group.explanation = explanation
                group.last_seen_at = last_ts
                groups_updated += 1
            else:
                group = CorrelationGroup(
                    rule_id=rule.id,
                    dedup_key=dedup_key,
                    entity_field=rule.group_by_field,
                    entity_value=entity_val,
                    source_ids=distinct_sources,
                    event_count=len(grp_events),
                    ioc_match_count=len(ti_matches),
                    max_anomaly_score=max_anom,
                    enriched_risk_score=enriched_risk,
                    explanation=explanation,
                    first_seen_at=first_ts,
                    last_seen_at=last_ts,
                )
                db.session.add(group)
                db.session.flush()
                groups_created += 1

            for ev in grp_events[:50]:
                if not CorrelationEvidence.query.filter_by(
                    group_id=group.id, evidence_kind="security_event", reference_id=ev.id
                ).first():
                    db.session.add(
                        CorrelationEvidence(
                            group_id=group.id,
                            evidence_kind="security_event",
                            reference_id=ev.id,
                            source_id=ev.source_id,
                            summary=(
                                f"{ev.event_category}/{ev.event_action} on "
                                f"{ev.hostname or 'unknown'}"
                            ),
                            is_observed=True,
                        )
                    )
            for tm in ti_matches[:20]:
                if not CorrelationEvidence.query.filter_by(
                    group_id=group.id, evidence_kind="ioc_match", reference_id=tm.id
                ).first():
                    db.session.add(
                        CorrelationEvidence(
                            group_id=group.id,
                            evidence_kind="ioc_match",
                            reference_id=tm.id,
                            source_id=tm.source_id,
                            summary=f"IOC match {tm.matched_field}={tm.matched_value}",
                            is_observed=True,
                        )
                    )

    db.session.commit()
    return {"groups_created": groups_created, "groups_updated": groups_updated}


def serialize_correlation_group(group: CorrelationGroup) -> dict[str, Any]:
    """Serialize a CorrelationGroup."""
    return {
        "id": group.id,
        "group_uuid": group.group_uuid,
        "rule_id": group.rule_id,
        "entity_field": group.entity_field,
        "entity_value": group.entity_value,
        "source_ids": group.source_ids or [],
        "event_count": group.event_count,
        "ioc_match_count": group.ioc_match_count,
        "max_anomaly_score": group.max_anomaly_score,
        "enriched_risk_score": group.enriched_risk_score,
        "explanation": group.explanation,
        "first_seen_at": group.first_seen_at.isoformat() if group.first_seen_at else None,
        "last_seen_at": group.last_seen_at.isoformat() if group.last_seen_at else None,
    }
