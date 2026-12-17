"""Sliding-window rate limiter with Redis primary and in-memory fallback."""

import threading
import time
from collections import defaultdict, deque
from flask import current_app

from app.extensions import get_redis_client

_LOCK = threading.Lock()
_IN_MEMORY_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


def check_rate_limit(key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
    """
    Check and record a request against a rate-limit bucket.

    Returns (allowed, retry_after_seconds).
    """
    now = time.time()
    if not current_app.config.get("TESTING"):
        try:
            client = get_redis_client(current_app.config["REDIS_URL"])
            redis_key = f"rl:{key}"
            pipe = client.pipeline()
            pipe.zremrangebyscore(redis_key, 0, now - window_seconds)
            pipe.zcard(redis_key)
            pipe.zadd(redis_key, {f"{now}:{threading.get_ident()}": now})
            pipe.expire(redis_key, window_seconds)
            _, current_count, _, _ = pipe.execute()
            if current_count >= max_requests:
                return False, window_seconds
            return True, 0
        except Exception:
            pass

    with _LOCK:
        bucket = _IN_MEMORY_BUCKETS[key]
        cutoff = now - window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= max_requests:
            retry_after = max(1, int(window_seconds - (now - bucket[0])))
            return False, retry_after
        bucket.append(now)
        return True, 0


def reset_in_memory_rate_limits() -> None:
    """Clear in-memory rate limit buckets (used in tests)."""
    with _LOCK:
        _IN_MEMORY_BUCKETS.clear()
