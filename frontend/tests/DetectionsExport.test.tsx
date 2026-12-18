import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { DetectionResultsPage } from "../src/features/detection/DetectionResultsPage";
import * as detectionApi from "../src/api/detection";

jest.mock("../src/api/detection");

describe("DetectionResultsPage export", () => {
  it("triggers CSV export via exportDetectionResultsApi", async () => {
    (detectionApi.fetchDetectionResults as jest.Mock).mockResolvedValue({
      success: true,
      data: { results: [] },
    });
    (detectionApi.exportDetectionResultsApi as jest.Mock).mockResolvedValue(
      new Blob(["id,rule_name\n1,SSH Brute Force\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-det");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <DetectionResultsPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(detectionApi.exportDetectionResultsApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
