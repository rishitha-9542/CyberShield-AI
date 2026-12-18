import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { NotificationsPage } from "../src/features/soc/NotificationsPage";
import * as socApi from "../src/api/soc";

jest.mock("../src/api/soc");

describe("NotificationsPage export", () => {
  it("triggers CSV export via exportNotificationsApi", async () => {
    (socApi.fetchNotifications as jest.Mock).mockResolvedValue({
      success: true,
      data: { notifications: [], unread_count: 0 },
    });
    (socApi.fetchNotificationPreferences as jest.Mock).mockResolvedValue({
      success: true,
      data: { preferences: null },
    });
    (socApi.exportNotificationsApi as jest.Mock).mockResolvedValue(
      new Blob(["id,event_type\n1,incident.assigned\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-notif");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <NotificationsPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(socApi.exportNotificationsApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
