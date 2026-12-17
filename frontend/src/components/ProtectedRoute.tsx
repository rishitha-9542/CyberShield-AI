import React from "react";
import { Navigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

interface ProtectedRouteProps {
  children: React.ReactNode;
  requiredPermission?: string;
}

export const ProtectedRoute: React.FC<ProtectedRouteProps> = ({
  children,
  requiredPermission,
}) => {
  const { isAuthenticated, isLoading, hasPermission } = useAuth();

  if (isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-soc-bg text-slate-300">
        Verifying session...
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }

  if (requiredPermission && !hasPermission(requiredPermission)) {
    return (
      <div className="rounded-xl border border-soc-critical/50 bg-soc-panel p-6 text-slate-200">
        <h2 className="text-lg font-semibold text-soc-critical">Access Denied</h2>
        <p className="mt-1 text-sm text-slate-400">
          You do not have permission ({requiredPermission}) to view this section.
        </p>
      </div>
    );
  }

  return <>{children}</>;
};
