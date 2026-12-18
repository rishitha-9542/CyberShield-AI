import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { RolesPage } from "../src/features/admin/RolesPage";
import * as rolesApi from "../src/api/roles";

jest.mock("../src/api/roles");

describe("RolesPage", () => {
  it("renders RBAC roles and permission matrix", async () => {
    (rolesApi.fetchRolesAndPermissions as jest.Mock).mockResolvedValue({
      roles: [
        {
          id: 1,
          name: "Admin",
          description: "Full administrative access",
          is_system: true,
          permissions: ["roles:read", "audit:read"],
        },
        {
          id: 2,
          name: "Viewer",
          description: "Read-only access",
          is_system: true,
          permissions: ["roles:read"],
        },
      ],
      permissions: [
        { id: 1, code: "roles:read", description: "Read RBAC roles" },
        { id: 2, code: "audit:read", description: "Read audit logs" },
      ],
    });

    render(
      <MemoryRouter>
        <RolesPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Admin")).toBeInTheDocument();
    });
    expect(screen.getByText("Viewer")).toBeInTheDocument();
    expect(screen.getByText("roles:read")).toBeInTheDocument();
    expect(screen.getByLabelText("Admin audit:read")).toBeChecked();
    expect(screen.getByLabelText("Viewer audit:read")).not.toBeChecked();
  });
});
