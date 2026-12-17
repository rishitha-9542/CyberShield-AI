import React from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "./components/ProtectedRoute";
import { AdminUsersPage } from "./features/admin/AdminUsersPage";
import { LoginPage } from "./features/auth/LoginPage";
import { ProfileMfaPage } from "./features/auth/ProfileMfaPage";
import { RegisterPage } from "./features/auth/RegisterPage";
import { BatchesPage } from "./features/logs/BatchesPage";
import { IngestionStatsPage } from "./features/logs/IngestionStatsPage";
import { LogExplorerPage } from "./features/logs/LogExplorerPage";
import { LogSourcesPage } from "./features/logs/LogSourcesPage";
import { LogUploadPage } from "./features/logs/LogUploadPage";
import { SocLayout } from "./layouts/SocLayout";

const SocDashboard: React.FC = () => (
  <>
    <header className="mb-6">
      <h2 className="text-2xl font-semibold text-white">Security Operations Center</h2>
      <p className="text-sm text-slate-400">
        Real-time defensive telemetry, ML anomaly detection, and incident response.
      </p>
    </header>
    <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        <p className="text-xs uppercase tracking-wider text-slate-400">Platform Status</p>
        <p className="mt-2 text-xl font-semibold text-soc-low">Operational</p>
      </div>
      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        <p className="text-xs uppercase tracking-wider text-slate-400">Detection Engine</p>
        <p className="mt-2 text-xl font-semibold text-soc-accent">Rules + Scikit-learn</p>
      </div>
      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        <p className="text-xs uppercase tracking-wider text-slate-400">Security Posture</p>
        <p className="mt-2 text-xl font-semibold text-white">Defensive Only</p>
      </div>
    </section>
  </>
);

export const App: React.FC = () => {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route
        path="/"
        element={
          <ProtectedRoute>
            <SocLayout>
              <SocDashboard />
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
