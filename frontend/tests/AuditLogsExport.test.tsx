import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AuditLogsPage } from "../src/features/admin/AuditLogsPage";
import * as auditApi from "../src/api/audit";

jest.mock("../src/api/audit");

describe("AuditLogsPage export", () => {
  it("triggers CSV export via exportAuditLogsApi", async () => {
    (auditApi.fetchAuditLogs as jest.Mock).mockResolvedValue({
      logs: [],
      meta: { page: 1, per_page: 25, total: 0 },
    });
    (auditApi.exportAuditLogsApi as jest.Mock).mockResolvedValue(
      new Blob(["id,event_type\n1,auth.login.success\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-audit");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <AuditLogsPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(auditApi.exportAuditLogsApi).toHaveBeenCalledWith({
        format: "csv",
        event_type: undefined,
      });
    });
  });
});
