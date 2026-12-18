import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { DetectionRulesPage } from "../src/features/detection/DetectionRulesPage";
import * as detectionApi from "../src/api/detection";

jest.mock("../src/api/detection");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("DetectionRulesPage export", () => {
  it("triggers CSV export via exportRulesApi", async () => {
    (detectionApi.fetchRules as jest.Mock).mockResolvedValue({
      success: true,
      data: { rules: [] },
    });
    (detectionApi.fetchMitreCoverageApi as jest.Mock).mockResolvedValue({
      success: true,
      data: { tactics: [] },
    });
    (detectionApi.exportRulesApi as jest.Mock).mockResolvedValue(
      new Blob(["id,name\n1,SSH Brute Force\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-rules");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <DetectionRulesPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(detectionApi.exportRulesApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
