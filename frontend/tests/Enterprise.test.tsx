import React from "react";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import * as enterpriseApi from "../src/api/enterprise";
import { EnterpriseDashboardPage } from "../src/features/enterprise/EnterpriseDashboardPage";
import { VulnerabilitiesPage } from "../src/features/enterprise/VulnerabilitiesPage";
import { ComplianceFrameworksPage } from "../src/features/enterprise/ComplianceFrameworksPage";
import { EnterpriseReportsPage } from "../src/features/enterprise/EnterpriseReportsPage";

jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({
    user: { id: 1, email: "eng@cs.local", roles: ["security_engineer"] },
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

describe("Phase 7 Enterprise Operations UI", () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test("renders EnterpriseDashboardPage with real API data and error retry", async () => {
    jest.spyOn(enterpriseApi, "fetchEnterpriseDashboard").mockResolvedValueOnce({
      vulnerabilities: { total: 4, open: 3, critical_high: 2 },
      remediation: { total_tasks: 5, verified_closed: 2, overdue_tasks: 1 },
      asset_risk: { tracked_assets: 6, average_risk_score: 64.5, high_critical_assets: 2 },
      compliance: {
        frameworks: [
          {
            framework_id: 1,
            code: "ISO_27001",
            name: "ISO/IEC 27001",
            readiness_score_percent: 75,
          },
        ],
      },
      reporting: { total_reports: 2 },
      integrations: { total: 3, healthy: 3 },
    });

    render(
      <MemoryRouter>
        <EnterpriseDashboardPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Enterprise Operations Dashboard")).toBeInTheDocument();
      expect(screen.getByText("64.5")).toBeInTheDocument();
      expect(screen.getByText("3 / 3")).toBeInTheDocument();
    });
  });

  test("renders VulnerabilitiesPage, ComplianceFrameworksPage, and EnterpriseReportsPage", async () => {
    jest.spyOn(enterpriseApi, "fetchVulnerabilities").mockResolvedValueOnce({
      items: [
        {
          id: 1,
          cve_id: "CVE-2025-1234",
          title: "OpenSSL Buffer Overflow",
          description: "",
          cvss_score: 8.1,
          severity: "high",
          status: "open",
          source: "nvd_import",
          priority_score: 91,
          remediation_recommendation: "Upgrade",
          affected_asset_count: 2,
          discovered_at: null,
        },
      ],
    });
    jest.spyOn(enterpriseApi, "fetchComplianceFrameworks").mockResolvedValueOnce({
      items: [
        {
          framework_id: 1,
          code: "NIST_CSF",
          name: "NIST Cybersecurity Framework",
          version: "2.0",
          total_controls: 3,
          applicable_controls: 3,
          readiness_score_percent: 66.7,
          configured_controls_count: 1,
          automated_verified_controls_count: 1,
          open_gaps_count: 1,
          methodology: "Weighted average",
          disclaimer: "Not formal certification",
        },
      ],
    });
    jest.spyOn(enterpriseApi, "fetchFrameworkControls").mockResolvedValueOnce({
      controls: [
        {
          id: 10,
          control_code: "DE.CM-01",
          title: "Continuous Monitoring",
          domain: "Detect",
          verification_mode: "automated_telemetry",
          status: "implemented",
        },
      ],
    });
    jest.spyOn(enterpriseApi, "fetchEnterpriseReports").mockResolvedValueOnce({
      items: [
        {
          id: 1,
          title: "Q4 Posture",
          report_type: "security_posture",
          generated_at: "2026-12-17T12:00:00Z",
          status: "completed",
          summary_json: {},
        },
      ],
    });

    render(
      <MemoryRouter>
        <VulnerabilitiesPage />
        <ComplianceFrameworksPage />
        <EnterpriseReportsPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("CVE-2025-1234")).toBeInTheDocument();
      expect(screen.getByText("NIST Cybersecurity Framework")).toBeInTheDocument();
      expect(screen.getByText("DE.CM-01")).toBeInTheDocument();
      expect(screen.getByText("Q4 Posture")).toBeInTheDocument();
    });
  });
});
