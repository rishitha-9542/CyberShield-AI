import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AlertsPage } from "../src/features/alerts/AlertsPage";
import * as detectionApi from "../src/api/detection";

jest.mock("../src/api/detection");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("AlertsPage export", () => {
  it("triggers CSV export with active filters", async () => {
    (detectionApi.fetchAlerts as jest.Mock).mockResolvedValue({
      success: true,
      data: { alerts: [] },
    });
    (detectionApi.exportAlertsApi as jest.Mock).mockResolvedValue(
      new Blob(["id,title\n1,Brute Force\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-alert");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <AlertsPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(detectionApi.exportAlertsApi).toHaveBeenCalledWith({
        format: "csv",
        severity: undefined,
        status: undefined,
      });
    });
  });
});
