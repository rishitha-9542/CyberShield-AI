import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { VulnerabilitiesPage } from "../src/features/enterprise/VulnerabilitiesPage";
import * as enterpriseApi from "../src/api/enterprise";

jest.mock("../src/api/enterprise");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("VulnerabilitiesPage export", () => {
  it("triggers CSV export via exportVulnerabilitiesApi", async () => {
    (enterpriseApi.fetchVulnerabilities as jest.Mock).mockResolvedValue({ items: [] });
    (enterpriseApi.exportVulnerabilitiesApi as jest.Mock).mockResolvedValue(
      new Blob(["id,cve_id\n1,CVE-2026-1001\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-vuln");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <VulnerabilitiesPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(enterpriseApi.exportVulnerabilitiesApi).toHaveBeenCalledWith({
        format: "csv",
        search: undefined,
      });
    });
  });
});
