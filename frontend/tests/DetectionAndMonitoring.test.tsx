import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import * as detectionApi from "../src/api/detection";
import { AuthProvider } from "../src/context/AuthContext";
import { AlertsPage } from "../src/features/alerts/AlertsPage";
import { DetectionRulesPage } from "../src/features/detection/DetectionRulesPage";
import { MonitoringDashboardPage } from "../src/features/monitoring/MonitoringDashboardPage";

jest.mock("../src/api/detection");

describe("Phase 4 Monitoring, Rules & Alerts UI", () => {
  beforeEach(() => {
    jest.resetAllMocks();
  });

  it("renders MonitoringDashboardPage metrics from backend API", async () => {
    (detectionApi.fetchMonitoringDashboard as jest.Mock).mockResolvedValue({
      success: true,
      data: {
        total_events: 42,
        active_rules: 4,
        total_alerts: 3,
        critical_high_alerts: 2,
        total_detections: 5,
        failed_or_partial_batches: 0,
        avg_risk_score: 72.5,
        max_risk_score: 88.0,
        alert_status_distribution: { new: 2, resolved: 1 },
        detection_category_breakdown: { authentication: 3 },
        event_volume_trends: [],
        source_health: [],
        recent_alerts: [],
      },
      error: null,
    });

    render(
      <MemoryRouter>
        <AuthProvider>
          <MonitoringDashboardPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Security Monitoring & SIEM Overview")).toBeInTheDocument();
      expect(screen.getByText("42")).toBeInTheDocument();
      expect(screen.getByText("Active Detection Rules")).toBeInTheDocument();
    });
  });

  it("renders empty state on DetectionRulesPage", async () => {
    (detectionApi.fetchRules as jest.Mock).mockResolvedValue({
      success: true,
      data: { rules: [] },
      error: null,
    });

    render(
      <MemoryRouter>
        <AuthProvider>
          <DetectionRulesPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("No detection rules configured.")).toBeInTheDocument();
    });
  });

  it("renders error state on AlertsPage when API fails", async () => {
    (detectionApi.fetchAlerts as jest.Mock).mockRejectedValue(new Error("API down"));

    render(
      <MemoryRouter>
        <AuthProvider>
          <AlertsPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Failed to load security alerts.")).toBeInTheDocument();
    });
  });
});
