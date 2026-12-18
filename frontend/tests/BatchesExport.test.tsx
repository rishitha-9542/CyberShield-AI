import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { BatchesPage } from "../src/features/logs/BatchesPage";
import * as logsApi from "../src/api/logs";

jest.mock("../src/api/logs");

describe("BatchesPage export", () => {
  it("triggers CSV export via exportBatchesApi", async () => {
    (logsApi.fetchBatches as jest.Mock).mockResolvedValue({
      success: true,
      data: { batches: [] },
    });
    (logsApi.exportBatchesApi as jest.Mock).mockResolvedValue(
      new Blob(["id,batch_uuid\n1,abc-123\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-batch");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <BatchesPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(logsApi.exportBatchesApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
