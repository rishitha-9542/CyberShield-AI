"""API v1 blueprint registration."""

from flask import Blueprint
from app.api.v1.audit import audit_bp
from app.api.v1.auth import auth_bp
from app.api.v1.health import health_bp
from app.api.v1.logs import logs_bp
from app.api.v1.roles import roles_bp
from app.api.v1.sources import sources_bp
from app.api.v1.users import users_bp

api_v1_bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")
api_v1_bp.register_blueprint(health_bp)
api_v1_bp.register_blueprint(auth_bp)
api_v1_bp.register_blueprint(users_bp)
api_v1_bp.register_blueprint(roles_bp)
api_v1_bp.register_blueprint(audit_bp)
api_v1_bp.register_blueprint(sources_bp)
api_v1_bp.register_blueprint(logs_bp)
