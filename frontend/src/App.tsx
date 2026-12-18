import React from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "./components/ProtectedRoute";
import { AdminUsersPage } from "./features/admin/AdminUsersPage";
import { AuditLogsPage } from "./features/admin/AuditLogsPage";
import { RolesPage } from "./features/admin/RolesPage";
import { AlertsPage } from "./features/alerts/AlertsPage";
import { LoginPage } from "./features/auth/LoginPage";
import { ProfileMfaPage } from "./features/auth/ProfileMfaPage";
import { RegisterPage } from "./features/auth/RegisterPage";
import { DetectionResultsPage } from "./features/detection/DetectionResultsPage";
import { DetectionRulesPage } from "./features/detection/DetectionRulesPage";
import { AssetRiskPage } from "./features/enterprise/AssetRiskPage";
import { ComplianceAssessmentsPage } from "./features/enterprise/ComplianceAssessmentsPage";
import { ComplianceFrameworksPage } from "./features/enterprise/ComplianceFrameworksPage";
import { EnterpriseDashboardPage } from "./features/enterprise/EnterpriseDashboardPage";
import { EnterpriseIntegrationsPage } from "./features/enterprise/EnterpriseIntegrationsPage";
import { EnterpriseReportsPage } from "./features/enterprise/EnterpriseReportsPage";
import { RemediationPage } from "./features/enterprise/RemediationPage";
import { SystemObservabilityPage } from "./features/enterprise/SystemObservabilityPage";
import { VulnerabilitiesPage } from "./features/enterprise/VulnerabilitiesPage";
import { AIAssistantPage } from "./features/intelligence/AIAssistantPage";
import { AIDashboardPage } from "./features/intelligence/AIDashboardPage";
import { CorrelationExplorerPage } from "./features/intelligence/CorrelationExplorerPage";
import { MLAnomalyPage } from "./features/intelligence/MLAnomalyPage";
import { ThreatIntelPage } from "./features/intelligence/ThreatIntelPage";
import { BatchesPage } from "./features/logs/BatchesPage";
import { IngestionStatsPage } from "./features/logs/IngestionStatsPage";
import { LogExplorerPage } from "./features/logs/LogExplorerPage";
import { LogSourcesPage } from "./features/logs/LogSourcesPage";
import { LogUploadPage } from "./features/logs/LogUploadPage";
import { MonitoringDashboardPage } from "./features/monitoring/MonitoringDashboardPage";
import { RiskOverviewPage } from "./features/monitoring/RiskOverviewPage";
import { CasesPage } from "./features/soc/CasesPage";
import { IncidentsPage } from "./features/soc/IncidentsPage";
import { InvestigationsPage } from "./features/soc/InvestigationsPage";
import { NotificationsPage } from "./features/soc/NotificationsPage";
import { PlaybooksPage } from "./features/soc/PlaybooksPage";
import { SlaMonitoringPage } from "./features/soc/SlaMonitoringPage";
import { SocOperationsPage } from "./features/soc/SocOperationsPage";
import { SocLayout } from "./layouts/SocLayout";

export const App: React.FC = () => {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route
        path="/"
        element={
          <ProtectedRoute requiredPermission="risk:read">
            <SocLayout>
              <MonitoringDashboardPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/ai/dashboard"
        element={
          <ProtectedRoute requiredPermission="ml:read">
            <SocLayout>
              <AIDashboardPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/ai/ml"
        element={
          <ProtectedRoute requiredPermission="ml:read">
            <SocLayout>
              <MLAnomalyPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/ai/threat-intel"
        element={
          <ProtectedRoute requiredPermission="ti:read">
            <SocLayout>
              <ThreatIntelPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/ai/correlation"
        element={
          <ProtectedRoute requiredPermission="rules:read">
            <SocLayout>
              <CorrelationExplorerPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/ai/assistant"
        element={
          <ProtectedRoute requiredPermission="ai:read">
            <SocLayout>
              <AIAssistantPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/soc/operations"
        element={
          <ProtectedRoute requiredPermission="incidents:read">
            <SocLayout>
              <SocOperationsPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/soc/incidents"
        element={
          <ProtectedRoute requiredPermission="incidents:read">
            <SocLayout>
              <IncidentsPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/soc/investigations"
        element={
          <ProtectedRoute requiredPermission="investigations:read">
            <SocLayout>
              <InvestigationsPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/soc/cases"
        element={
          <ProtectedRoute requiredPermission="cases:read">
            <SocLayout>
              <CasesPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/soc/sla"
        element={
          <ProtectedRoute requiredPermission="sla:read">
            <SocLayout>
              <SlaMonitoringPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/notifications"
        element={
          <ProtectedRoute requiredPermission="notifications:read">
            <SocLayout>
              <NotificationsPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/alerts"
        element={
          <ProtectedRoute requiredPermission="alerts:read">
            <SocLayout>
              <AlertsPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/rules"
        element={
          <ProtectedRoute requiredPermission="rules:read">
            <SocLayout>
              <DetectionRulesPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/detections"
        element={
          <ProtectedRoute requiredPermission="rules:read">
            <SocLayout>
              <DetectionResultsPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/risk"
        element={
          <ProtectedRoute requiredPermission="risk:read">
            <SocLayout>
              <RiskOverviewPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/sources"
        element={
          <ProtectedRoute requiredPermission="sources:read">
            <SocLayout>
              <LogSourcesPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/logs/upload"
        element={
          <ProtectedRoute requiredPermission="logs:ingest">
            <SocLayout>
              <LogUploadPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/logs/batches"
        element={
          <ProtectedRoute requiredPermission="logs:read">
            <SocLayout>
              <BatchesPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/logs/explorer"
        element={
          <ProtectedRoute requiredPermission="logs:read">
            <SocLayout>
              <LogExplorerPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/logs/stats"
        element={
          <ProtectedRoute requiredPermission="logs:read">
            <SocLayout>
              <IngestionStatsPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/profile"
        element={
          <ProtectedRoute>
            <SocLayout>
              <ProfileMfaPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/admin"
        element={
          <ProtectedRoute requiredPermission="users:read">
            <SocLayout>
              <AdminUsersPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/enterprise/dashboard"
        element={
          <ProtectedRoute requiredPermission="vuln:read">
            <SocLayout>
              <EnterpriseDashboardPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/vulnerabilities"
        element={
          <ProtectedRoute requiredPermission="vuln:read">
            <SocLayout>
              <VulnerabilitiesPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/remediation"
        element={
          <ProtectedRoute requiredPermission="remediation:read">
            <SocLayout>
              <RemediationPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/enterprise/asset-risk"
        element={
          <ProtectedRoute requiredPermission="remediation:read">
            <SocLayout>
              <AssetRiskPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/compliance/frameworks"
        element={
          <ProtectedRoute requiredPermission="compliance:read">
            <SocLayout>
              <ComplianceFrameworksPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/compliance/assessments"
        element={
          <ProtectedRoute requiredPermission="compliance:read">
            <SocLayout>
              <ComplianceAssessmentsPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/soc/playbooks"
        element={
          <ProtectedRoute requiredPermission="incidents:read">
            <SocLayout>
              <PlaybooksPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/admin/audit"
        element={
          <ProtectedRoute requiredPermission="audit:read">
            <SocLayout>
              <AuditLogsPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/admin/roles"
        element={
          <ProtectedRoute requiredPermission="roles:read">
            <SocLayout>
              <RolesPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/enterprise/reports"
        element={
          <ProtectedRoute requiredPermission="reports:read">
            <SocLayout>
              <EnterpriseReportsPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/enterprise/integrations"
        element={
          <ProtectedRoute requiredPermission="integrations:read">
            <SocLayout>
              <EnterpriseIntegrationsPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route
        path="/observability"
        element={
          <ProtectedRoute requiredPermission="risk:read">
            <SocLayout>
              <SystemObservabilityPage />
            </SocLayout>
          </ProtectedRoute>
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
};

export default App;
