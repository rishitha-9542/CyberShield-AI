"""Asynchronous Celery tasks for Threat Intelligence feed sync and IOC matching."""

from flask import current_app

from app.extensions import celery_app, db
from app.models.threat_intel import ThreatIntelFeed
from app.services.threat_intel_service import match_iocs_against_events, sync_threat_feed


@celery_app.task(
    bind=True,
    name="cybershield.sync_threat_feed",
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=3,
    acks_late=True,
)
def sync_threat_feed_task(
    self,
    feed_id: int,
    raw_content: str | None = None,
    actor_id: int | None = None,
    actor_email: str | None = None,
) -> dict:
    """Synchronize a Threat Intelligence feed asynchronously."""
    feed = db.session.get(ThreatIntelFeed, feed_id)
    if not feed:
        raise ValueError(f"ThreatIntelFeed {feed_id} not found")
    return sync_threat_feed(
        feed, raw_content=raw_content, actor_id=actor_id, actor_email=actor_email
    )


@celery_app.task(
    bind=True,
    name="cybershield.match_iocs_against_events",
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=3,
    acks_late=True,
)
def match_iocs_task(self, source_id: int | None = None, limit: int = 500) -> dict:
    """Match active IOCs against normalized security events."""
    return match_iocs_against_events(source_id=source_id, limit=limit)


def dispatch_feed_sync(
    feed: ThreatIntelFeed,
    raw_content: str | None = None,
    actor_id: int | None = None,
    actor_email: str | None = None,
) -> dict:
    """Run feed sync eagerly in tests or enqueue via Celery."""
    if current_app.config.get("CELERY_TASK_ALWAYS_EAGER"):
        return sync_threat_feed(
            feed, raw_content=raw_content, actor_id=actor_id, actor_email=actor_email
        )
    sync_threat_feed_task.delay(
        feed.id, raw_content=raw_content, actor_id=actor_id, actor_email=actor_email
    )
    return {"status": "queued"}
