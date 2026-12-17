import React from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "./components/ProtectedRoute";
import { AdminUsersPage } from "./features/admin/AdminUsersPage";
import { AlertsPage } from "./features/alerts/AlertsPage";
import { LoginPage } from "./features/auth/LoginPage";
import { ProfileMfaPage } from "./features/auth/ProfileMfaPage";
import { RegisterPage } from "./features/auth/RegisterPage";
import { DetectionResultsPage } from "./features/detection/DetectionResultsPage";
import { DetectionRulesPage } from "./features/detection/DetectionRulesPage";
import { BatchesPage } from "./features/logs/BatchesPage";
import { IngestionStatsPage } from "./features/logs/IngestionStatsPage";
import { LogExplorerPage } from "./features/logs/LogExplorerPage";
import { LogSourcesPage } from "./features/logs/LogSourcesPage";
import { LogUploadPage } from "./features/logs/LogUploadPage";
import { MonitoringDashboardPage } from "./features/monitoring/MonitoringDashboardPage";
import { RiskOverviewPage } from "./features/monitoring/RiskOverviewPage";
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
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
};

export default App;
