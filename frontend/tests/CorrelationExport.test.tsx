import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { CorrelationExplorerPage } from "../src/features/intelligence/CorrelationExplorerPage";
import * as intelApi from "../src/api/intelligence";

jest.mock("../src/api/intelligence");

describe("CorrelationExplorerPage export", () => {
  it("triggers CSV export via exportCorrelationGroupsApi", async () => {
    (intelApi.fetchCorrelationGroups as jest.Mock).mockResolvedValue({
      success: true,
      data: { groups: [] },
    });
    (intelApi.exportCorrelationGroupsApi as jest.Mock).mockResolvedValue(
      new Blob(["id,group_key\n1,10.0.0.5\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-corr");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <CorrelationExplorerPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(intelApi.exportCorrelationGroupsApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
