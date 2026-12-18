import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AuditLogsPage } from "../src/features/admin/AuditLogsPage";
import * as auditApi from "../src/api/audit";

jest.mock("../src/api/audit");

describe("AuditLogsPage", () => {
  it("renders security audit logs and pagination info", async () => {
    (auditApi.fetchAuditLogs as jest.Mock).mockResolvedValue({
      logs: [
        {
          id: 10,
          actor_id: 1,
          actor_email: "admin@cybershield.local",
          actor_ip: "127.0.0.1",
          event_type: "auth.login.success",
          outcome: "success",
          resource_type: "user",
          resource_id: "1",
          details: { mfa: true },
          created_at: "2026-12-18T09:00:00Z",
        },
      ],
      meta: { page: 1, per_page: 25, total: 1 },
    });

    render(
      <MemoryRouter>
        <AuditLogsPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("auth.login.success")).toBeInTheDocument();
    });
    expect(screen.getByText("admin@cybershield.local")).toBeInTheDocument();
    expect(screen.getByText(/1 total events/i)).toBeInTheDocument();
  });
});
