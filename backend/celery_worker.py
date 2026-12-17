"""Celery worker entry point bound to the Flask application context."""

import os
from app import create_app
from app.extensions import celery_app

flask_app = create_app(os.getenv("FLASK_ENV", "development"))
celery = celery_app
