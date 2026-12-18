import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { RemediationPage } from "../src/features/enterprise/RemediationPage";
import * as enterpriseApi from "../src/api/enterprise";

jest.mock("../src/api/enterprise");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("RemediationPage export", () => {
  it("triggers CSV export via exportRemediationTasksApi", async () => {
    (enterpriseApi.fetchRemediationTasks as jest.Mock).mockResolvedValue({ items: [] });
    (enterpriseApi.exportRemediationTasksApi as jest.Mock).mockResolvedValue(
      new Blob(["id,title\n1,Patch OpenSSL\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-rem");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <RemediationPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(enterpriseApi.exportRemediationTasksApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
