import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AdminUsersPage } from "../src/features/admin/AdminUsersPage";
import * as authApi from "../src/api/auth";

jest.mock("../src/api/auth");

describe("AdminUsersPage export", () => {
  it("triggers CSV export via exportUsersApi", async () => {
    (authApi.fetchUsers as jest.Mock).mockResolvedValue({ success: true, data: { users: [] } });
    (authApi.fetchRoles as jest.Mock).mockResolvedValue({ success: true, data: { roles: [] } });
    (authApi.fetchAuditLogs as jest.Mock).mockResolvedValue({ success: true, data: { logs: [] } });
    (authApi.exportUsersApi as jest.Mock).mockResolvedValue(
      new Blob(["id,email\n1,admin@cybershield.local\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-users");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <AdminUsersPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(authApi.exportUsersApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
