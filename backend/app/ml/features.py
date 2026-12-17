"""Feature extraction from normalized SecurityEvent records for ML anomaly detection."""

import hashlib
from datetime import timezone
from typing import Any

import numpy as np

FEATURE_NAMES = [
    "severity_score",
    "hour_utc",
    "is_authentication",
    "is_network",
    "has_source_ip",
    "has_destination_ip",
    "has_username",
    "raw_length",
    "action_bucket",
]

_SEVERITY_MAP = {
    "info": 1.0,
    "low": 2.0,
    "medium": 3.0,
    "high": 4.0,
    "critical": 5.0,
}


def extract_event_features(event: Any) -> list[float]:
    """
    Safely extract numeric features from a SecurityEvent or event-like object.

    Handles missing or malformed fields without raising exceptions.
    """
    sev = str(getattr(event, "severity", "info") or "info").strip().lower()
    severity_score = _SEVERITY_MAP.get(sev, 1.0)

    ts = getattr(event, "event_timestamp", None)
    if ts is not None:
        ts_utc = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        hour_utc = float(ts_utc.hour)
    else:
        hour_utc = 0.0

    cat = str(getattr(event, "event_category", "") or "").strip().lower()
    is_auth = 1.0 if cat in ("authentication", "account_management", "authorization") else 0.0
    is_net = 1.0 if cat in ("network", "network_security") else 0.0

    has_src_ip = 1.0 if getattr(event, "source_ip", None) else 0.0
    has_dst_ip = 1.0 if getattr(event, "destination_ip", None) else 0.0
    has_user = 1.0 if getattr(event, "username", None) else 0.0

    raw_ev = getattr(event, "raw_event", "") or ""
    raw_length = float(min(len(str(raw_ev)), 10000))

    action = str(getattr(event, "event_action", "unknown") or "unknown").strip().lower()
    digest = hashlib.sha256(action.encode("utf-8")).hexdigest()
    action_bucket = float(int(digest[:4], 16) % 100)

    return [
        severity_score,
        hour_utc,
        is_auth,
        is_net,
        has_src_ip,
        has_dst_ip,
        has_user,
        raw_length,
        action_bucket,
    ]


def build_feature_matrix(events: list[Any]) -> np.ndarray:
    """Build a 2D numpy float64 matrix for Scikit-learn training/inference."""
    if not events:
        return np.empty((0, len(FEATURE_NAMES)), dtype=np.float64)
    return np.asarray([extract_event_features(ev) for ev in events], dtype=np.float64)
