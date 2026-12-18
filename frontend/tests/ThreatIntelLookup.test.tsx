import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { ThreatIntelPage } from "../src/features/intelligence/ThreatIntelPage";
import * as intelApi from "../src/api/intelligence";

jest.mock("../src/api/intelligence");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("ThreatIntelPage observable lookup", () => {
  it("looks up an observable and displays match count", async () => {
    (intelApi.fetchThreatFeeds as jest.Mock).mockResolvedValue({ success: true, data: { feeds: [] } });
    (intelApi.fetchThreatIocs as jest.Mock).mockResolvedValue({ success: true, data: { iocs: [] } });
    (intelApi.fetchThreatMatches as jest.Mock).mockResolvedValue({ success: true, data: { matches: [] } });
    (intelApi.lookupThreatIocApi as jest.Mock).mockResolvedValue({
      success: true,
      data: {
        query: "203.0.113.88",
        matched: true,
        indicators: [{ id: 1, ioc_type: "ip", value: "203.0.113.88", confidence: 90, severity: "high" }],
        recent_matches: [],
      },
    });

    render(
      <MemoryRouter>
        <ThreatIntelPage />
      </MemoryRouter>
    );

    const input = await screen.findByPlaceholderText(/Lookup observable/i);
    fireEvent.change(input, { target: { value: "203.0.113.88" } });
    fireEvent.click(screen.getByRole("button", { name: /Lookup Observable/i }));

    await waitFor(() => {
      expect(screen.getByText(/1 active IOC match\(es\)/i)).toBeInTheDocument();
    });
  });
});
