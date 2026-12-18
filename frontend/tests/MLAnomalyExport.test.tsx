import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { MLAnomalyPage } from "../src/features/intelligence/MLAnomalyPage";
import * as intelApi from "../src/api/intelligence";

jest.mock("../src/api/intelligence");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("MLAnomalyPage export", () => {
  it("triggers CSV export via exportMlAnomaliesApi", async () => {
    (intelApi.fetchMLModels as jest.Mock).mockResolvedValue({ success: true, data: { models: [] } });
    (intelApi.fetchAnomalies as jest.Mock).mockResolvedValue({
      success: true,
      data: { anomalies: [] },
    });
    (intelApi.exportMlAnomaliesApi as jest.Mock).mockResolvedValue(
      new Blob(["id,anomaly_score\n1,0.92\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-ml");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <MLAnomalyPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(intelApi.exportMlAnomaliesApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
