import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { InvestigationsPage } from "../src/features/soc/InvestigationsPage";
import * as socApi from "../src/api/soc";

jest.mock("../src/api/soc");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("InvestigationsPage export", () => {
  it("triggers CSV export via exportInvestigationsApi", async () => {
    (socApi.fetchInvestigations as jest.Mock).mockResolvedValue({
      success: true,
      data: { investigations: [] },
    });
    (socApi.exportInvestigationsApi as jest.Mock).mockResolvedValue(
      new Blob(["id,investigation_ref\n1,INV-0001\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-inv");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <InvestigationsPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(socApi.exportInvestigationsApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
