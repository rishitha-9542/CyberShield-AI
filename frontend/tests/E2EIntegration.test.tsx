import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import * as enterpriseApi from "../src/api/enterprise";
import { EnterpriseDashboardPage } from "../src/features/enterprise/EnterpriseDashboardPage";
import { RemediationPage } from "../src/features/enterprise/RemediationPage";
import { AssetRiskPage } from "../src/features/enterprise/AssetRiskPage";
import { EnterpriseIntegrationsPage } from "../src/features/enterprise/EnterpriseIntegrationsPage";

jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({
    user: { id: 1, email: "admin@cs.local", roles: ["admin"] },
    hasPermission: () => true,
  }),
}));

jest.mock("recharts", () => {
  const Original = jest.requireActual("recharts");
  return {
    ...Original,
    ResponsiveContainer: ({ children }: { children: React.ReactNode }) => (
      <div style={{ width: 500, height: 300 }}>{children}</div>
    ),
  };
});

describe("Phase 8 End-to-End Frontend States", () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test("EnterpriseDashboardPage handles error state and recovers on retry", async () => {
    const spy = jest
      .spyOn(enterpriseApi, "fetchEnterpriseDashboard")
      .mockRejectedValueOnce(new Error("Network offline"))
      .mockResolvedValueOnce({
        vulnerabilities: { total: 2, open: 1, critical_high: 1 },
        remediation: { total_tasks: 2, verified_closed: 1, overdue_tasks: 0 },
        asset_risk: { tracked_assets: 1, average_risk_score: 42, high_critical_assets: 0 },
        compliance: { frameworks: [] },
        reporting: { total_reports: 1 },
        integrations: { total: 1, healthy: 1 },
      });

    render(
      <MemoryRouter>
        <EnterpriseDashboardPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Failed to load enterprise dashboard")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText("Retry"));

    await waitFor(() => {
      expect(screen.getByText("Enterprise Operations Dashboard")).toBeInTheDocument();
      expect(screen.getByText("42")).toBeInTheDocument();
    });
    expect(spy).toHaveBeenCalledTimes(2);
  });

  test("renders RemediationPage, AssetRiskPage, and EnterpriseIntegrationsPage empty states", async () => {
    jest.spyOn(enterpriseApi, "fetchRemediationTasks").mockResolvedValueOnce({ items: [] });
    jest.spyOn(enterpriseApi, "fetchAssetRiskProfiles").mockResolvedValueOnce({ items: [] });
    jest.spyOn(enterpriseApi, "fetchIntegrations").mockResolvedValueOnce({ items: [] });
    jest.spyOn(enterpriseApi, "fetchWebhooks").mockResolvedValueOnce({ items: [] });

    render(
      <MemoryRouter>
        <RemediationPage />
        <AssetRiskPage />
        <EnterpriseIntegrationsPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("No remediation tasks found.")).toBeInTheDocument();
      expect(screen.getByText("No asset risk profiles calculated yet.")).toBeInTheDocument();
      expect(screen.getByText("No integrations configured.")).toBeInTheDocument();
    });
  });
});
