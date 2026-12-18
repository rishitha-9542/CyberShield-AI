import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { CasesPage } from "../src/features/soc/CasesPage";
import * as socApi from "../src/api/soc";

jest.mock("../src/api/soc");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("CasesPage export", () => {
  it("triggers CSV export via exportCasesApi", async () => {
    (socApi.fetchCases as jest.Mock).mockResolvedValue({
      success: true,
      data: { cases: [] },
    });
    (socApi.exportCasesApi as jest.Mock).mockResolvedValue(
      new Blob(["id,case_ref\n1,CASE-0001\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-case");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <CasesPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(socApi.exportCasesApi).toHaveBeenCalledWith({ format: "csv" });
    });
  });
});
