"""Service layer for real-DB enterprise reporting, CSV/PDF export, and scheduling."""

import csv
import io
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import or_

from app.extensions import db
from app.models.compliance import ComplianceFramework, ComplianceGap
from app.models.detection import Alert
from app.models.logs import LogSource, SecurityEvent
from app.models.ml import AnomalyDetectionResult
from app.models.remediation import AssetRiskProfile, RemediationTask
from app.models.reporting import EnterpriseReport, ReportExecution, ReportSchedule
from app.models.soc import SecurityIncident
from app.models.threat_intel import ThreatIndicator, ThreatIndicatorMatch
from app.models.vulnerability import Vulnerability
from app.schemas.vulnerability import parse_optional_datetime
from app.services.audit_service import record_audit_event
from app.services.compliance_service import calculate_framework_score
from app.services.ingestion_service import get_accessible_source_ids, user_can_access_source

VALID_REPORT_TYPES = {
    "security_posture",
    "vulnerability",
    "asset_risk",
    "remediation",
    "compliance",
    "incident_alert",
    "threat_intel",
    "ml_anomaly",
}
VALID_EXPORT_FORMATS = {"json", "csv", "pdf"}


def _ensure_source_access(user: Any, source_id: int) -> None:
    source = db.session.get(LogSource, source_id)
    if not source:
        raise ValueError("Referenced log source not found")
    if not user_can_access_source(user, source):
        raise PermissionError("Not authorized to access the specified log source")


def _scope_query(query: Any, model: Any, user: Any, explicit_source_id: int | None = None) -> Any:
    if explicit_source_id is not None:
        return query.filter(model.source_id == explicit_source_id)
    if "admin" in user.get_role_names():
        return query
    accessible = get_accessible_source_ids(user)
    if accessible:
        return query.filter(or_(model.source_id.is_(None), model.source_id.in_(accessible)))
    return query.filter(model.source_id.is_(None))


def _apply_date_range(
    query: Any, column: Any, date_from: datetime | None, date_to: datetime | None
) -> Any:
    if date_from:
        query = query.filter(column >= date_from)
    if date_to:
        query = query.filter(column <= date_to)
    return query


def _safe_csv_cell(val: Any) -> str:
    text = str(val if val is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def _build_report_metrics(
    report_type: str,
    user: Any,
    date_from: datetime | None,
    date_to: datetime | None,
    asset_filter: str | None,
    source_id: int | None,
) -> dict[str, Any]:
    """Compute real database metrics for the requested report type."""
    metrics: dict[str, Any] = {}

    if report_type in {"security_posture", "vulnerability"}:
        vq = _scope_query(Vulnerability.query, Vulnerability, user, source_id)
        vq = _apply_date_range(vq, Vulnerability.discovered_at, date_from, date_to)
        vulns = vq.all()
        metrics["vulnerabilities"] = {
            "total": len(vulns),
            "open": sum(1 for v in vulns if v.status == "open"),
            "critical": sum(1 for v in vulns if v.severity == "critical"),
            "high": sum(1 for v in vulns if v.severity == "high"),
            "remediated": sum(1 for v in vulns if v.status == "remediated"),
        }

    if report_type in {"security_posture", "asset_risk"}:
        aq = _scope_query(AssetRiskProfile.query, AssetRiskProfile, user, source_id)
        if asset_filter:
            aq = aq.filter(AssetRiskProfile.asset_identifier.ilike(f"%{asset_filter}%"))
        profiles = aq.all()
        avg_risk = (
            round(sum(p.risk_score for p in profiles) / len(profiles), 2) if profiles else 0.0
        )
        metrics["asset_risk"] = {
            "tracked_assets": len(profiles),
            "average_risk_score": avg_risk,
            "critical_risk_assets": sum(1 for p in profiles if p.risk_level == "critical"),
            "high_risk_assets": sum(1 for p in profiles if p.risk_level == "high"),
        }

    if report_type in {"security_posture", "remediation"}:
        rq = _scope_query(RemediationTask.query, RemediationTask, user, source_id)
        rq = _apply_date_range(rq, RemediationTask.created_at, date_from, date_to)
        if asset_filter:
            rq = rq.filter(RemediationTask.asset_identifier.ilike(f"%{asset_filter}%"))
        tasks = rq.all()
        now = datetime.now(timezone.utc)
        overdue = sum(
            1
            for t in tasks
            if t.due_date
            and (t.due_date if t.due_date.tzinfo else t.due_date.replace(tzinfo=timezone.utc)) < now
            and t.status not in {"verified_closed", "risk_accepted", "rejected"}
        )
        metrics["remediation"] = {
            "total_tasks": len(tasks),
            "verified_closed": sum(1 for t in tasks if t.status == "verified_closed"),
            "open_or_in_progress": sum(1 for t in tasks if t.status in {"open", "in_progress"}),
            "overdue_tasks": overdue,
        }

    if report_type in {"security_posture", "compliance"}:
        fws = ComplianceFramework.query.filter_by(is_active=True).all()
        scores = [calculate_framework_score(fw, user) for fw in fws]
        metrics["compliance"] = {
            "frameworks": [
                {
                    "code": s["code"],
                    "name": s["name"],
                    "readiness_score_percent": s["readiness_score_percent"],
                    "open_gaps_count": s["open_gaps_count"],
                }
                for s in scores
            ],
            "total_open_gaps": ComplianceGap.query.filter_by(status="open").count(),
        }

    if report_type in {"security_posture", "incident_alert"}:
        alert_q = _apply_date_range(Alert.query, Alert.first_seen_at, date_from, date_to)
        if source_id is not None:
            alert_q = alert_q.filter(Alert.source_id == source_id)
        elif "admin" not in user.get_role_names():
            accessible = get_accessible_source_ids(user)
            alert_q = (
                alert_q.filter(Alert.source_id.in_(accessible))
                if accessible
                else alert_q.filter(Alert.id == -1)
            )
        alerts = alert_q.all()
        inc_q = _apply_date_range(
            SecurityIncident.query, SecurityIncident.created_at, date_from, date_to
        )
        incidents = inc_q.all()
        metrics["incidents_and_alerts"] = {
            "total_alerts": len(alerts),
            "critical_high_alerts": sum(1 for a in alerts if a.severity in {"critical", "high"}),
            "total_incidents": len(incidents),
            "open_incidents": sum(1 for i in incidents if i.status not in {"resolved", "closed"}),
        }

    if report_type in {"security_posture", "threat_intel"}:
        match_q = _apply_date_range(
            ThreatIndicatorMatch.query, ThreatIndicatorMatch.matched_at, date_from, date_to
        )
        if source_id is not None:
            match_q = match_q.filter(ThreatIndicatorMatch.source_id == source_id)
        metrics["threat_intelligence"] = {
            "active_indicators": ThreatIndicator.query.filter_by(is_active=True).count(),
            "ioc_matches_in_window": match_q.count(),
        }

    if report_type in {"security_posture", "ml_anomaly"}:
        ml_q = _apply_date_range(
            AnomalyDetectionResult.query, AnomalyDetectionResult.evaluated_at, date_from, date_to
        )
        total_ml = ml_q.count()
        anomalies = ml_q.filter(AnomalyDetectionResult.is_anomaly.is_(True)).count()
        metrics["ml_anomalies"] = {
            "total_evaluated": total_ml,
            "anomalies_detected": anomalies,
        }

    metrics["events_observed"] = _apply_date_range(
        SecurityEvent.query, SecurityEvent.event_timestamp, date_from, date_to
    ).count()

    return metrics


def generate_report(payload: dict[str, Any], user: Any) -> EnterpriseReport:
    """Generate and persist an enterprise report from live database records."""
    report_type = str(payload.get("report_type") or "security_posture").strip().lower()
    if report_type not in VALID_REPORT_TYPES:
        raise ValueError(f"report_type must be one of {sorted(VALID_REPORT_TYPES)}")

    title = str(payload.get("title") or f"{report_type.replace('_', ' ').title()} Report").strip()
    date_from = parse_optional_datetime(payload.get("date_from"))
    date_to = parse_optional_datetime(payload.get("date_to"))
    if date_from and date_to and date_from > date_to:
        raise ValueError("date_from cannot be after date_to")

    source_id = payload.get("source_id")
    if source_id is not None:
        source_id = int(source_id)
        _ensure_source_access(user, source_id)

    asset_filter = str(payload.get("asset_filter") or "").strip()[:160] or None
    now = datetime.now(timezone.utc)
    metrics = _build_report_metrics(report_type, user, date_from, date_to, asset_filter, source_id)

    summary = {
        "generated_at": now.isoformat(),
        "date_range": {
            "from": date_from.isoformat() if date_from else None,
            "to": date_to.isoformat() if date_to else None,
        },
        "asset_filter": asset_filter,
        "source_id": source_id,
        "metrics": metrics,
        "methodology": (
            "Metrics are aggregated directly from authorized CyberShield AI database records "
            "scoped to the requesting user's RBAC and log source permissions."
        ),
        "limitations": (
            "Counts reflect only ingested telemetry, configured controls, and imported "
            "vulnerabilities within the selected filters; unmonitored assets are not represented."
        ),
    }

    report = EnterpriseReport(
        title=title[:255],
        report_type=report_type,
        date_from=date_from,
        date_to=date_to,
        asset_filter=asset_filter,
        source_id=source_id,
        generated_by_id=user.id,
        generated_at=now,
        summary_json=summary,
        status="completed",
    )
    db.session.add(report)
    db.session.commit()

    record_audit_event(
        event_type="report.generated",
        actor_id=user.id,
        resource_type="enterprise_report",
        resource_id=str(report.id),
        details={"report_type": report_type, "source_id": source_id},
    )
    return report


def serialize_report(report: EnterpriseReport) -> dict[str, Any]:
    return {
        "id": report.id,
        "title": report.title,
        "report_type": report.report_type,
        "date_from": report.date_from.isoformat() if report.date_from else None,
        "date_to": report.date_to.isoformat() if report.date_to else None,
        "asset_filter": report.asset_filter,
        "source_id": report.source_id,
        "generated_by_id": report.generated_by_id,
        "generated_at": report.generated_at.isoformat() if report.generated_at else None,
        "status": report.status,
        "summary_json": report.summary_json,
    }


def get_authorized_report(report_id: int, user: Any) -> EnterpriseReport | None:
    report = db.session.get(EnterpriseReport, report_id)
    if not report:
        return None
    if report.source_id is not None:
        _ensure_source_access(user, report.source_id)
    return report


def list_reports(user: Any) -> list[dict[str, Any]]:
    query = _scope_query(EnterpriseReport.query, EnterpriseReport, user)
    reports = query.order_by(EnterpriseReport.id.desc()).limit(100).all()
    return [serialize_report(r) for r in reports]


def export_report_csv(report: EnterpriseReport) -> bytes:
    """Export report metrics to CSV with formula-injection neutralization."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Section", "Metric", "Value"])
    writer.writerow(["metadata", "title", _safe_csv_cell(report.title)])
    writer.writerow(["metadata", "report_type", _safe_csv_cell(report.report_type)])
    writer.writerow(["metadata", "generated_at", _safe_csv_cell(report.generated_at.isoformat())])
    metrics = (report.summary_json or {}).get("metrics") or {}
    for section, value in metrics.items():
        if isinstance(value, dict):
            for k, v in value.items():
                writer.writerow([_safe_csv_cell(section), _safe_csv_cell(k), _safe_csv_cell(v)])
        else:
            writer.writerow(["summary", _safe_csv_cell(section), _safe_csv_cell(value)])
    return output.getvalue().encode("utf-8")


def export_report_pdf(report: EnterpriseReport) -> bytes:
    """Generate a valid minimal PDF-1.4 document summarizing the enterprise report."""
    lines = [
        f"CyberShield AI Enterprise Report: {report.title}",
        f"Type: {report.report_type} | Generated: {report.generated_at.isoformat()}",
        f"Date Range: {report.date_from.isoformat() if report.date_from else 'All'} to "
        f"{report.date_to.isoformat() if report.date_to else 'Now'}",
    ]
    metrics = (report.summary_json or {}).get("metrics") or {}
    for section, val in metrics.items():
        lines.append(f"{section}: {val}")
    lines.append(f"Limitations: {(report.summary_json or {}).get('limitations', '')[:100]}")

    def _pdf_escape(text: str) -> str:
        return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    text_cmds = ["BT", "/F1 10 Tf", "40 760 Td", "14 TL"]
    for idx, line in enumerate(lines[:35]):
        escaped = _pdf_escape(line[:95])
        if idx == 0:
            text_cmds.append(f"({escaped}) Tj")
        else:
            text_cmds.append(f"T* ({escaped}) Tj")
    text_cmds.append("ET")
    stream_bytes = "\n".join(text_cmds).encode("latin-1", errors="replace")

    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
        + stream_bytes
        + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]

    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(buf)


def create_report_schedule(payload: dict[str, Any], user: Any) -> ReportSchedule:
    name = str(payload.get("name") or "").strip()
    if not name:
        raise ValueError("name is required")
    report_type = str(payload.get("report_type") or "security_posture").strip().lower()
    if report_type not in VALID_REPORT_TYPES:
        raise ValueError(f"report_type must be one of {sorted(VALID_REPORT_TYPES)}")
    fmt = str(payload.get("export_format") or "pdf").strip().lower()
    if fmt not in VALID_EXPORT_FORMATS:
        raise ValueError(f"export_format must be one of {sorted(VALID_EXPORT_FORMATS)}")
    source_id = payload.get("source_id")
    if source_id is not None:
        source_id = int(source_id)
        _ensure_source_access(user, source_id)

    schedule = ReportSchedule(
        name=name[:160],
        report_type=report_type,
        cron_expression=str(payload.get("cron_expression") or "0 6 * * 1").strip()[:64],
        export_format=fmt,
        asset_filter=str(payload.get("asset_filter") or "").strip()[:160] or None,
        source_id=source_id,
        created_by_id=user.id,
    )
    db.session.add(schedule)
    db.session.commit()
    return schedule


def list_schedules(user: Any) -> list[dict[str, Any]]:
    query = _scope_query(ReportSchedule.query, ReportSchedule, user)
    return [
        {
            "id": s.id,
            "name": s.name,
            "report_type": s.report_type,
            "cron_expression": s.cron_expression,
            "export_format": s.export_format,
            "source_id": s.source_id,
            "is_active": s.is_active,
            "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None,
            "executions": [
                {"id": e.id, "status": e.status, "report_id": e.report_id}
                for e in (s.executions or [])[-5:]
            ],
        }
        for s in query.order_by(ReportSchedule.id.desc()).all()
    ]


def execute_report_schedule(schedule_id: int, actor_id: int) -> ReportExecution:
    schedule = db.session.get(ReportSchedule, schedule_id)
    if not schedule:
        raise LookupError("Report schedule not found")
    from app.models.user import User

    user = db.session.get(User, actor_id)
    execution = ReportExecution(schedule_id=schedule.id, status="running")
    db.session.add(execution)
    db.session.flush()
    try:
        report = generate_report(
            {
                "title": f"{schedule.name} (Scheduled)",
                "report_type": schedule.report_type,
                "asset_filter": schedule.asset_filter,
                "source_id": schedule.source_id,
            },
            user,
        )
        now = datetime.now(timezone.utc)
        execution.report_id = report.id
        execution.status = "completed"
        execution.completed_at = now
        schedule.last_run_at = now
        db.session.commit()
    except Exception as exc:
        execution.status = "failed"
        execution.error_message = str(exc)
        execution.completed_at = datetime.now(timezone.utc)
        db.session.commit()
    return execution
