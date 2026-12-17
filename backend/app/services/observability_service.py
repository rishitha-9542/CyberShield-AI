"""Structured logging, request correlation, latency metrics, and readiness checks."""

import json
import logging
import os
import time
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any

from flask import Flask, g, request
from sqlalchemy import text

from app.extensions import db
from app.models.detection import Alert
from app.models.integration import IntegrationConfig
from app.models.logs import IngestionBatch, SecurityEvent
from app.models.ml import AnomalyDetectionResult, MLModelVersion
from app.tasks.reliability_tasks import get_worker_health_status

_LATENCIES_MS: deque[float] = deque(maxlen=1000)
_METRICS_COUNTERS: dict[str, int] = {
    "requests_total": 0,
    "errors_5xx_total": 0,
    "errors_4xx_total": 0,
}

_logger = logging.getLogger("cybershield.observability")


def reset_observability_metrics() -> None:
    """Reset in-memory request metrics (for isolated testing)."""
    _LATENCIES_MS.clear()
    _METRICS_COUNTERS["requests_total"] = 0
    _METRICS_COUNTERS["errors_5xx_total"] = 0
    _METRICS_COUNTERS["errors_4xx_total"] = 0


def register_observability_hooks(app: Flask) -> None:
    """Attach request/correlation ID and latency measurement hooks to Flask."""

    @app.before_request
    def _start_request_timer() -> None:
        g.request_start_ns = time.perf_counter_ns()
        g.request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        g.correlation_id = request.headers.get("X-Correlation-ID") or g.request_id

    @app.after_request
    def _record_request_metrics(response):
        start_ns = getattr(g, "request_start_ns", None)
        latency_ms = (
            round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 2) if start_ns else 0.0
        )
        _LATENCIES_MS.append(latency_ms)
        _METRICS_COUNTERS["requests_total"] += 1
        if response.status_code >= 500:
            _METRICS_COUNTERS["errors_5xx_total"] += 1
        elif response.status_code >= 400:
            _METRICS_COUNTERS["errors_4xx_total"] += 1

        req_id = getattr(g, "request_id", str(uuid.uuid4()))
        corr_id = getattr(g, "correlation_id", req_id)
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Correlation-ID"] = corr_id

        log_record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "request_id": req_id,
            "correlation_id": corr_id,
            "method": request.method,
            "path": request.path,
            "status_code": response.status_code,
            "latency_ms": latency_ms,
        }
        _logger.info(json.dumps(log_record))
        return response


def check_database_health() -> dict[str, Any]:
    """Verify database connectivity and measure query latency."""
    start = time.perf_counter_ns()
    try:
        db.session.execute(text("SELECT 1"))
        latency_ms = round((time.perf_counter_ns() - start) / 1_000_000.0, 2)
        return {"status": "healthy", "latency_ms": latency_ms}
    except Exception as exc:
        return {"status": "unhealthy", "error": str(exc)}


def check_redis_health(redis_url: str) -> dict[str, Any]:
    """Check Redis reachability safely without failing when offline in unit tests."""
    try:
        import redis

        client = redis.Redis.from_url(redis_url, socket_connect_timeout=0.5, socket_timeout=0.5)
        start = time.perf_counter_ns()
        pong = client.ping()
        latency_ms = round((time.perf_counter_ns() - start) / 1_000_000.0, 2)
        return {"status": "healthy" if pong else "unhealthy", "latency_ms": latency_ms}
    except Exception:
        return {"status": "unreachable"}


def get_observability_snapshot(redis_url: str) -> dict[str, Any]:
    """Return real observed API, DB, Redis, Celery, ingestion, ML, and integration metrics."""
    latencies = sorted(_LATENCIES_MS)
    count = len(latencies)
    avg_ms = round(sum(latencies) / count, 2) if count else 0.0
    p95_idx = min(count - 1, int(count * 0.95)) if count else 0
    p95_ms = latencies[p95_idx] if count else 0.0

    cutoff_24h = datetime.now(timezone.utc) - timedelta(hours=24)

    return {
        "api": {
            "requests_total": _METRICS_COUNTERS["requests_total"],
            "errors_4xx_total": _METRICS_COUNTERS["errors_4xx_total"],
            "errors_5xx_total": _METRICS_COUNTERS["errors_5xx_total"],
            "avg_latency_ms": avg_ms,
            "p95_latency_ms": p95_ms,
        },
        "database": check_database_health(),
        "redis": check_redis_health(redis_url),
        "workers": get_worker_health_status(),
        "ingestion": {
            "total_events": SecurityEvent.query.count(),
            "events_last_24h": SecurityEvent.query.filter(
                SecurityEvent.ingested_at >= cutoff_24h
            ).count(),
            "total_batches": IngestionBatch.query.count(),
        },
        "detections": {
            "total_alerts": Alert.query.count(),
        },
        "ml": {
            "model_versions": MLModelVersion.query.count(),
            "anomaly_evaluations": AnomalyDetectionResult.query.count(),
        },
        "integrations": {
            "total": IntegrationConfig.query.count(),
            "healthy": IntegrationConfig.query.filter_by(health_status="healthy").count(),
        },
        "process": {
            "pid": os.getpid(),
        },
    }
