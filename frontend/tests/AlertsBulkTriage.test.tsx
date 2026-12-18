import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AlertsPage } from "../src/features/alerts/AlertsPage";
import * as detectionApi from "../src/api/detection";

jest.mock("../src/api/detection");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("AlertsPage bulk triage", () => {
  it("selects alerts and calls bulkUpdateAlertStatusApi", async () => {
    (detectionApi.fetchAlerts as jest.Mock).mockResolvedValue({
      success: true,
      data: {
        alerts: [
          {
            id: 11,
            title: "Brute Force",
            severity: "high",
            status: "new",
            risk_score: 75,
            hit_count: 3,
            last_seen_at: "2026-12-18T10:00:00Z",
          },
        ],
      },
    });
    (detectionApi.bulkUpdateAlertStatusApi as jest.Mock).mockResolvedValue({
      success: true,
      data: { updated_count: 1, updated_ids: [11] },
    });

    render(
      <MemoryRouter>
        <AlertsPage />
      </MemoryRouter>
    );

    const checkbox = await screen.findByLabelText("Select alert 11");
    fireEvent.click(checkbox);
    fireEvent.click(screen.getByRole("button", { name: /Apply Bulk Triage/i }));

    await waitFor(() => {
      expect(detectionApi.bulkUpdateAlertStatusApi).toHaveBeenCalledWith([11], "acknowledged");
    });
  });
});
