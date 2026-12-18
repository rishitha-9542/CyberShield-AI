import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { LogExplorerPage } from "../src/features/logs/LogExplorerPage";
import * as logsApi from "../src/api/logs";

jest.mock("../src/api/logs");

describe("LogExplorerPage export", () => {
  it("triggers CSV export with active filters", async () => {
    (logsApi.fetchSecurityEvents as jest.Mock).mockResolvedValue({
      success: true,
      data: { events: [] },
    });
    (logsApi.exportSecurityEventsApi as jest.Mock).mockResolvedValue(
      new Blob(["id,hostname\n1,web-01\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-url");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <LogExplorerPage />
      </MemoryRouter>
    );

    const exportBtn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(exportBtn);

    await waitFor(() => {
      expect(logsApi.exportSecurityEventsApi).toHaveBeenCalledWith({
        format: "csv",
        severity: undefined,
        q: undefined,
      });
    });
  });
});
