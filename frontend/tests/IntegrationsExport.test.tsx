import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { EnterpriseIntegrationsPage } from "../src/features/enterprise/EnterpriseIntegrationsPage";
import * as enterpriseApi from "../src/api/enterprise";

jest.mock("../src/api/enterprise");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("EnterpriseIntegrationsPage export", () => {
  it("triggers CSV export with success feedback", async () => {
    (enterpriseApi.fetchIntegrations as jest.Mock).mockResolvedValue({ items: [] });
    (enterpriseApi.fetchWebhooks as jest.Mock).mockResolvedValue({ items: [] });
    (enterpriseApi.exportIntegrationsApi as jest.Mock).mockResolvedValue(
      new Blob(["id,name\n1,Jira\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-int");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <EnterpriseIntegrationsPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(enterpriseApi.exportIntegrationsApi).toHaveBeenCalledWith({ format: "csv" });
    });
    expect(await screen.findByText(/Exported integrations as CSV/i)).toBeInTheDocument();
  });

  it("shows error feedback when export fails", async () => {
    (enterpriseApi.fetchIntegrations as jest.Mock).mockResolvedValue({ items: [] });
    (enterpriseApi.fetchWebhooks as jest.Mock).mockResolvedValue({ items: [] });
    (enterpriseApi.exportIntegrationsApi as jest.Mock).mockRejectedValue(new Error("boom"));

    render(
      <MemoryRouter>
        <EnterpriseIntegrationsPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export JSON/i });
    fireEvent.click(btn);

    expect(
      await screen.findByText(/Failed to export integrations as JSON/i)
    ).toBeInTheDocument();
  });
});
