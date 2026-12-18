"""API v1 blueprint registration."""

from flask import Blueprint
from app.api.v1.ai_assistant import ai_bp
from app.api.v1.alerts import alerts_bp
from app.api.v1.audit import audit_bp
from app.api.v1.auth import auth_bp
from app.api.v1.cases import cases_bp
from app.api.v1.compliance import compliance_bp
from app.api.v1.correlation import correlation_bp
from app.api.v1.health import health_bp
from app.api.v1.incidents import incidents_bp
from app.api.v1.integrations import integrations_bp
from app.api.v1.investigations import investigations_bp
from app.api.v1.logs import logs_bp
from app.api.v1.ml import ml_bp
from app.api.v1.monitoring import monitoring_bp
from app.api.v1.notifications import notifications_bp
from app.api.v1.observability import observability_bp
from app.api.v1.playbooks import playbooks_bp
from app.api.v1.remediation import remediation_bp
from app.api.v1.reports import reports_bp
from app.api.v1.roles import roles_bp
from app.api.v1.rules import rules_bp
from app.api.v1.sla import sla_bp
from app.api.v1.sources import sources_bp
from app.api.v1.threat_intel import ti_bp
from app.api.v1.users import users_bp
from app.api.v1.vulnerabilities import vulnerabilities_bp

api_v1_bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")
api_v1_bp.register_blueprint(health_bp)
api_v1_bp.register_blueprint(auth_bp)
api_v1_bp.register_blueprint(users_bp)
api_v1_bp.register_blueprint(roles_bp)
api_v1_bp.register_blueprint(audit_bp)
api_v1_bp.register_blueprint(sources_bp)
api_v1_bp.register_blueprint(logs_bp)
api_v1_bp.register_blueprint(ml_bp)
api_v1_bp.register_blueprint(rules_bp)
api_v1_bp.register_blueprint(alerts_bp)
api_v1_bp.register_blueprint(monitoring_bp)
api_v1_bp.register_blueprint(incidents_bp)
api_v1_bp.register_blueprint(investigations_bp)
api_v1_bp.register_blueprint(cases_bp)
api_v1_bp.register_blueprint(notifications_bp)
api_v1_bp.register_blueprint(sla_bp)
api_v1_bp.register_blueprint(ti_bp)
api_v1_bp.register_blueprint(correlation_bp)
api_v1_bp.register_blueprint(ai_bp)
api_v1_bp.register_blueprint(vulnerabilities_bp)
api_v1_bp.register_blueprint(remediation_bp)
api_v1_bp.register_blueprint(compliance_bp)
api_v1_bp.register_blueprint(reports_bp)
api_v1_bp.register_blueprint(integrations_bp)
api_v1_bp.register_blueprint(observability_bp)
api_v1_bp.register_blueprint(playbooks_bp)
