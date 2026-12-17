"""Flask extension instances bound during app factory initialization."""

from celery import Celery
from flask_cors import CORS
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
import redis

db = SQLAlchemy()
migrate = Migrate()
cors = CORS()
celery_app = Celery("cybershield")


def get_redis_client(redis_url: str) -> redis.Redis:
    """Create a Redis client configured with short socket timeouts."""
    return redis.from_url(
        redis_url,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
    )
