"""SQLAlchemy ORM models for CyberShield AI."""

from app.models.ai_assistant import AIMessage, AIProviderConfig, AIResponseEvidence, AISession
from app.models.audit import AuditLog
from app.models.background import BackgroundTaskRun
from app.models.compliance import (
    ComplianceAssessment,
    ComplianceControl,
    ComplianceEvidence,
    ComplianceFramework,
    ComplianceGap,
)
from app.models.correlation import CorrelationEvidence, CorrelationGroup, CorrelationRule
from app.models.detection import (
    Alert,
    AlertHistory,
    AlertNote,
    DetectionResult,
    DetectionRule,
    RiskAssessment,
)
from app.models.integration import (
    IntegrationConfig,
    IntegrationExecution,
    WebhookDeliveryNonce,
    WebhookSubscription,
)
from app.models.logs import (
    EventProcessingStatus,
    IngestionBatch,
    LogSource,
    ParsingError,
    SecurityEvent,
)
from app.models.ml import AnomalyDetectionResult, MLModel, MLModelVersion, ModelTrainingRun
from app.models.playbook import IncidentPlaybookRun, ResponsePlaybook
from app.models.threat_intel import ThreatIndicator, ThreatIndicatorMatch, ThreatIntelFeed
from app.models.rbac import Permission, Role, role_permissions, user_roles
from app.models.remediation import (
    AssetRiskProfile,
    RemediationHistory,
    RemediationTask,
    RiskAcceptance,
)
from app.models.reporting import EnterpriseReport, ReportExecution, ReportSchedule
from app.models.soc import (
    CaseActivity,
    CaseAssignmentHistory,
    CaseComment,
    CaseIncident,
    IncidentActivity,
    IncidentAlert,
    IncidentAssignmentHistory,
    Investigation,
    InvestigationEvidence,
    InvestigationFinding,
    InvestigationNote,
    Notification,
    NotificationPreference,
    SecurityCase,
    SecurityIncident,
    SlaPolicy,
    SlaTracking,
)
from app.models.token import RefreshToken, RevokedAccessToken
from app.models.user import User
from app.models.vulnerability import (
    Vulnerability,
    VulnerabilityAsset,
    VulnerabilityException,
    VulnerabilityReference,
)

__all__ = [
    "AIMessage",
    "AIProviderConfig",
    "AIResponseEvidence",
    "AISession",
    "Alert",
    "AlertHistory",
    "AlertNote",
    "AnomalyDetectionResult",
    "AssetRiskProfile",
    "AuditLog",
    "BackgroundTaskRun",
    "MLModel",
    "MLModelVersion",
    "ModelTrainingRun",
    "CaseActivity",
    "CaseAssignmentHistory",
    "CaseComment",
    "CaseIncident",
    "ComplianceAssessment",
    "ComplianceControl",
    "ComplianceEvidence",
    "ComplianceFramework",
    "ComplianceGap",
    "CorrelationEvidence",
    "CorrelationGroup",
    "CorrelationRule",
    "DetectionResult",
    "DetectionRule",
    "EnterpriseReport",
    "EventProcessingStatus",
    "IncidentActivity",
    "IncidentAlert",
    "IncidentAssignmentHistory",
    "IncidentPlaybookRun",
    "IngestionBatch",
    "IntegrationConfig",
    "IntegrationExecution",
    "Investigation",
    "InvestigationEvidence",
    "InvestigationFinding",
    "InvestigationNote",
    "LogSource",
    "Notification",
    "NotificationPreference",
    "ParsingError",
    "Permission",
    "RefreshToken",
    "RemediationHistory",
    "RemediationTask",
    "ReportExecution",
    "ReportSchedule",
    "ResponsePlaybook",
    "RevokedAccessToken",
    "RiskAcceptance",
    "RiskAssessment",
    "Role",
    "SecurityCase",
    "SecurityEvent",
    "SecurityIncident",
    "SlaPolicy",
    "SlaTracking",
    "ThreatIndicator",
    "ThreatIndicatorMatch",
    "ThreatIntelFeed",
    "User",
    "Vulnerability",
    "VulnerabilityAsset",
    "VulnerabilityException",
    "VulnerabilityReference",
    "WebhookDeliveryNonce",
    "WebhookSubscription",
    "role_permissions",
    "user_roles",
]
