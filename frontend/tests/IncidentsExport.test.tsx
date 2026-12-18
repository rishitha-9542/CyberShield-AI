import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { IncidentsPage } from "../src/features/soc/IncidentsPage";
import * as socApi from "../src/api/soc";

jest.mock("../src/api/soc");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("IncidentsPage export", () => {
  it("triggers CSV export via exportIncidentsApi", async () => {
    (socApi.fetchIncidents as jest.Mock).mockResolvedValue({
      success: true,
      data: { incidents: [] },
    });
    (socApi.exportIncidentsApi as jest.Mock).mockResolvedValue(
      new Blob(["id,incident_ref\n1,INC-0001\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-inc");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <IncidentsPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(socApi.exportIncidentsApi).toHaveBeenCalledWith({ format: "csv" });
    });
  });
});
