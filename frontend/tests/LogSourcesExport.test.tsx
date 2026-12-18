import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { LogSourcesPage } from "../src/features/logs/LogSourcesPage";
import * as logsApi from "../src/api/logs";

jest.mock("../src/api/logs");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("LogSourcesPage export", () => {
  it("triggers CSV export via exportLogSourcesApi", async () => {
    (logsApi.fetchLogSources as jest.Mock).mockResolvedValue({
      success: true,
      data: { sources: [] },
    });
    (logsApi.exportLogSourcesApi as jest.Mock).mockResolvedValue(
      new Blob(["id,name\n1,linux-auth\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-src");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <LogSourcesPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(logsApi.exportLogSourcesApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
