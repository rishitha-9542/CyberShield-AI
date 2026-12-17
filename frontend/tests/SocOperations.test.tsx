import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import * as socApi from "../src/api/soc";
import { AuthProvider } from "../src/context/AuthContext";
import { CasesPage } from "../src/features/soc/CasesPage";
import { IncidentsPage } from "../src/features/soc/IncidentsPage";
import { InvestigationsPage } from "../src/features/soc/InvestigationsPage";
import { NotificationsPage } from "../src/features/soc/NotificationsPage";
import { SlaMonitoringPage } from "../src/features/soc/SlaMonitoringPage";
import { SocOperationsPage } from "../src/features/soc/SocOperationsPage";

jest.mock("../src/api/soc");

describe("Phase 5 SOC Operations UI", () => {
  beforeEach(() => {
    jest.resetAllMocks();
  });

  it("renders SocOperationsPage metrics from backend API", async () => {
    (socApi.fetchSocOverview as jest.Mock).mockResolvedValue({
      success: true,
      data: {
        open_incidents: 4,
        total_incidents: 6,
        critical_high_incidents: 2,
        incidents_by_status: { new: 2, investigating: 2 },
        incidents_by_severity: { critical: 1, high: 1 },
        active_investigations: 3,
        open_cases: 2,
        sla_breaches: 1,
        recent_activity: [],
      },
      error: null,
    });

    render(
      <MemoryRouter>
        <AuthProvider>
          <SocOperationsPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("SOC Operations Center")).toBeInTheDocument();
      expect(screen.getByText("Open Incidents")).toBeInTheDocument();
    });
  });

  it("renders empty states for IncidentsPage, InvestigationsPage, and CasesPage", async () => {
    (socApi.fetchIncidents as jest.Mock).mockResolvedValue({
      success: true,
      data: { incidents: [] },
      error: null,
    });
    (socApi.fetchInvestigations as jest.Mock).mockResolvedValue({
      success: true,
      data: { investigations: [] },
      error: null,
    });
    (socApi.fetchCases as jest.Mock).mockResolvedValue({
      success: true,
      data: { cases: [] },
      error: null,
    });

    render(
      <MemoryRouter>
        <AuthProvider>
          <IncidentsPage />
          <InvestigationsPage />
          <CasesPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("No security incidents recorded.")).toBeInTheDocument();
      expect(screen.getByText("No investigations created yet.")).toBeInTheDocument();
      expect(screen.getByText("No security cases open.")).toBeInTheDocument();
    });
  });

  it("renders NotificationsPage and SlaMonitoringPage", async () => {
    (socApi.fetchNotifications as jest.Mock).mockResolvedValue({
      success: true,
      data: { notifications: [], unread_count: 0 },
      error: null,
    });
    (socApi.fetchNotificationPreferences as jest.Mock).mockResolvedValue({
      success: true,
      data: {
        preferences: {
          user_id: 1,
          in_app_enabled: true,
          notify_on_critical: true,
          notify_on_assignment: true,
          notify_on_status_change: true,
          notify_on_comments: true,
          notify_on_sla_breach: true,
        },
      },
      error: null,
    });
    (socApi.fetchSlaOverview as jest.Mock).mockResolvedValue({
      success: true,
      data: {
        total_tracked: 2,
        active_tracked: 1,
        breached_count: 0,
        compliant_count: 2,
        compliance_rate_percent: 100,
        is_elapsed_time_only: true,
      },
      error: null,
    });
    (socApi.fetchSlaTracking as jest.Mock).mockResolvedValue({
      success: true,
      data: { tracking: [] },
      error: null,
    });

    render(
      <MemoryRouter>
        <AuthProvider>
          <NotificationsPage />
          <SlaMonitoringPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Notifications Center (0 Unread)")).toBeInTheDocument();
      expect(screen.getByText("SLA & Escalation Monitoring")).toBeInTheDocument();
      expect(screen.getByText("100%")).toBeInTheDocument();
    });
  });
});
