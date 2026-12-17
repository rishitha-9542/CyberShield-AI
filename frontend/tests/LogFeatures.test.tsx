import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import * as logsApi from "../src/api/logs";
import { AuthProvider } from "../src/context/AuthContext";
import { LogExplorerPage } from "../src/features/logs/LogExplorerPage";
import { LogSourcesPage } from "../src/features/logs/LogSourcesPage";

jest.mock("../src/api/logs");

describe("Phase 3 Log Management & Explorer UI", () => {
  beforeEach(() => {
    jest.resetAllMocks();
  });

  it("renders empty state on LogSourcesPage when no sources exist", async () => {
    (logsApi.fetchLogSources as jest.Mock).mockResolvedValue({
      success: true,
      data: { sources: [] },
      error: null,
    });

    render(
      <MemoryRouter>
        <AuthProvider>
          <LogSourcesPage />
        </AuthProvider>
      </MemoryRouter>
    );

    expect(screen.getByText("Authorized Log Sources")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText("No log sources configured yet.")).toBeInTheDocument();
    });
  });

  it("renders error state on LogExplorerPage when query fails", async () => {
    (logsApi.fetchSecurityEvents as jest.Mock).mockRejectedValue(new Error("Network error"));

    render(
      <MemoryRouter>
        <AuthProvider>
          <LogExplorerPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(
        screen.getByText("Failed to query normalized security events.")
      ).toBeInTheDocument();
    });
  });
});
