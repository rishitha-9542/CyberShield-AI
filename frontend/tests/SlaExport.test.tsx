import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { SlaMonitoringPage } from "../src/features/soc/SlaMonitoringPage";
import * as socApi from "../src/api/soc";

jest.mock("../src/api/soc");

describe("SlaMonitoringPage export", () => {
  it("triggers CSV export via exportSlaTrackingApi", async () => {
    (socApi.fetchSlaOverview as jest.Mock).mockResolvedValue({
      success: true,
      data: {
        total_tracked: 0,
        active_tracked: 0,
        breached_count: 0,
        compliant_count: 0,
        compliance_rate_percent: 100,
      },
    });
    (socApi.fetchSlaTracking as jest.Mock).mockResolvedValue({
      success: true,
      data: { tracking: [] },
    });
    (socApi.exportSlaTrackingApi as jest.Mock).mockResolvedValue(
      new Blob(["id,entity_type\n1,incident\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-sla");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <SlaMonitoringPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(socApi.exportSlaTrackingApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
