"""Shared Pytest fixtures for CyberShield AI backend tests."""

import pytest
from app import create_app
from app.extensions import db
from app.services.rbac_seed import seed_rbac
from app.utils.rate_limiter import reset_in_memory_rate_limits


@pytest.fixture()
def app():
    """Create a fresh Flask app and in-memory database for each test."""
    application = create_app("testing")
    reset_in_memory_rate_limits()
    with application.app_context():
        db.create_all()
        seed_rbac()
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    """Return a Flask test client."""
    return app.test_client()
