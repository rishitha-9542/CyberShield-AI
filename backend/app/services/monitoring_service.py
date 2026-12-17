"""Security monitoring statistics and trend aggregation service."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func

from app.extensions import db
from app.models.detection import Alert, DetectionResult, DetectionRule, RiskAssessment
from app.models.logs import IngestionBatch, LogSource, SecurityEvent
from app.services.alert_service import serialize_alert
from app.services.ingestion_service import get_accessible_source_ids, serialize_log_source
from app.services.rule_seed import seed_default_detection_rules


def get_monitoring_dashboard(user: Any) -> dict[str, Any]:
    """Compute real-time SOC monitoring statistics scoped to user's accessible sources."""
    seed_default_detection_rules()
    accessible_ids = get_accessible_source_ids(user)

    ev_q = db.session.query(func.count(SecurityEvent.id))
    alert_q = db.session.query(func.count(Alert.id))
    crit_high_q = db.session.query(func.count(Alert.id)).filter(
        Alert.severity.in_(["critical", "high"])
    )
    status_q = db.session.query(Alert.status, func.count(Alert.id))
    cat_q = db.session.query(Alert.category, func.count(Alert.id))
    src_q = LogSource.query
    recent_alerts_q = Alert.query
    risk_q = db.session.query(func.avg(RiskAssessment.score), func.max(RiskAssessment.score))
    batch_fail_q = db.session.query(func.count(IngestionBatch.id)).filter(
        IngestionBatch.status.in_(["failed", "completed_with_errors"])
    )
    det_count_q = db.session.query(func.count(DetectionResult.id))

    if accessible_ids is not None:
        ev_q = ev_q.filter(SecurityEvent.source_id.in_(accessible_ids))
        alert_q = alert_q.filter(Alert.source_id.in_(accessible_ids))
        crit_high_q = crit_high_q.filter(Alert.source_id.in_(accessible_ids))
        status_q = status_q.filter(Alert.source_id.in_(accessible_ids))
        cat_q = cat_q.filter(Alert.source_id.in_(accessible_ids))
        src_q = src_q.filter(LogSource.id.in_(accessible_ids))
        recent_alerts_q = recent_alerts_q.filter(Alert.source_id.in_(accessible_ids))
        risk_q = risk_q.filter(RiskAssessment.source_id.in_(accessible_ids))
        batch_fail_q = batch_fail_q.filter(IngestionBatch.source_id.in_(accessible_ids))
        det_count_q = det_count_q.filter(DetectionResult.source_id.in_(accessible_ids))

    active_rules = (
        db.session.query(func.count(DetectionRule.id))
        .filter(DetectionRule.is_enabled.is_(True))
        .scalar()
        or 0
    )

    alert_status_dist = {status: count for status, count in status_q.group_by(Alert.status).all()}
    detection_categories = {cat: count for cat, count in cat_q.group_by(Alert.category).all()}

    # Event volume trends (last 24 hours bucketed by hour)
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=24)
    trend_q = SecurityEvent.query.filter(SecurityEvent.event_timestamp >= cutoff)
    if accessible_ids is not None:
        trend_q = trend_q.filter(SecurityEvent.source_id.in_(accessible_ids))
    trend_events = trend_q.all()
    hourly_counts: dict[str, int] = defaultdict(int)
    for ev in trend_events:
        ts = ev.event_timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        bucket = ts.strftime("%Y-%m-%d %H:00")
        hourly_counts[bucket] += 1

    event_trends = [{"hour": k, "count": hourly_counts[k]} for k in sorted(hourly_counts.keys())]

    avg_risk, max_risk = risk_q.first() or (None, None)
    sources = src_q.order_by(LogSource.id.desc()).limit(20).all()
    recent_alerts = (
        recent_alerts_q.order_by(Alert.last_seen_at.desc(), Alert.id.desc()).limit(10).all()
    )

    return {
        "total_events": ev_q.scalar() or 0,
        "active_rules": active_rules,
        "total_alerts": alert_q.scalar() or 0,
        "critical_high_alerts": crit_high_q.scalar() or 0,
        "total_detections": det_count_q.scalar() or 0,
        "failed_or_partial_batches": batch_fail_q.scalar() or 0,
        "avg_risk_score": round(float(avg_risk), 2) if avg_risk is not None else 0.0,
        "max_risk_score": round(float(max_risk), 2) if max_risk is not None else 0.0,
        "alert_status_distribution": alert_status_dist,
        "detection_category_breakdown": detection_categories,
        "event_volume_trends": event_trends,
        "source_health": [serialize_log_source(s) for s in sources],
        "recent_alerts": [serialize_alert(a) for a in recent_alerts],
    }
