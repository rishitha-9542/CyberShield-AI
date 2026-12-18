import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { ThreatIntelPage } from "../src/features/intelligence/ThreatIntelPage";
import * as intelApi from "../src/api/intelligence";

jest.mock("../src/api/intelligence");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("ThreatIntelPage export", () => {
  it("triggers CSV export via exportThreatIocsApi", async () => {
    (intelApi.fetchThreatFeeds as jest.Mock).mockResolvedValue({ success: true, data: { feeds: [] } });
    (intelApi.fetchThreatIocs as jest.Mock).mockResolvedValue({ success: true, data: { iocs: [] } });
    (intelApi.fetchThreatMatches as jest.Mock).mockResolvedValue({ success: true, data: { matches: [] } });
    (intelApi.exportThreatIocsApi as jest.Mock).mockResolvedValue(
      new Blob(["id,ioc_type,value\n1,ip,203.0.113.99\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-ti");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <ThreatIntelPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(intelApi.exportThreatIocsApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
