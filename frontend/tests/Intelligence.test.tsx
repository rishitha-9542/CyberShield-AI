import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import * as intelApi from "../src/api/intelligence";
import { AuthProvider } from "../src/context/AuthContext";
import { AIAssistantPage } from "../src/features/intelligence/AIAssistantPage";
import { AIDashboardPage } from "../src/features/intelligence/AIDashboardPage";
import { CorrelationExplorerPage } from "../src/features/intelligence/CorrelationExplorerPage";
import { MLAnomalyPage } from "../src/features/intelligence/MLAnomalyPage";
import { ThreatIntelPage } from "../src/features/intelligence/ThreatIntelPage";

jest.mock("../src/api/intelligence");

describe("Phase 6 AI Intelligence, ML & Threat Intel UI", () => {
  beforeEach(() => {
    jest.resetAllMocks();
  });

  it("renders AIDashboardPage metrics from backend APIs", async () => {
    (intelApi.fetchAnomalyTrends as jest.Mock).mockResolvedValue({
      success: true,
      data: { total_evaluated: 25, total_anomalies: 2, trends: [] },
      error: null,
    });
    (intelApi.fetchThreatIocs as jest.Mock).mockResolvedValue({
      success: true,
      data: { iocs: [] },
      error: null,
    });
    (intelApi.fetchCorrelationGroups as jest.Mock).mockResolvedValue({
      success: true,
      data: { groups: [] },
      error: null,
    });
    (intelApi.fetchAIProviders as jest.Mock).mockResolvedValue({
      success: true,
      data: { providers: [{ id: 1, name: "CyberShield-Local-Grounded" }] },
      error: null,
    });

    render(
      <MemoryRouter>
        <AuthProvider>
          <AIDashboardPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("AI Intelligence & Threat Overview")).toBeInTheDocument();
      expect(screen.getByText("25")).toBeInTheDocument();
    });
  });

  it("renders empty states for MLAnomalyPage, ThreatIntelPage, and CorrelationExplorerPage", async () => {
    (intelApi.fetchMLModels as jest.Mock).mockResolvedValue({
      success: true,
      data: { models: [] },
      error: null,
    });
    (intelApi.fetchAnomalies as jest.Mock).mockResolvedValue({
      success: true,
      data: { anomalies: [] },
      error: null,
    });
    (intelApi.fetchThreatFeeds as jest.Mock).mockResolvedValue({
      success: true,
      data: { feeds: [] },
      error: null,
    });
    (intelApi.fetchThreatIocs as jest.Mock).mockResolvedValue({
      success: true,
      data: { iocs: [] },
      error: null,
    });
    (intelApi.fetchThreatMatches as jest.Mock).mockResolvedValue({
      success: true,
      data: { matches: [] },
      error: null,
    });
    (intelApi.fetchCorrelationGroups as jest.Mock).mockResolvedValue({
      success: true,
      data: { groups: [] },
      error: null,
    });

    render(
      <MemoryRouter>
        <AuthProvider>
          <MLAnomalyPage />
          <ThreatIntelPage />
          <CorrelationExplorerPage />
          <AIAssistantPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("No anomaly results evaluated yet.")).toBeInTheDocument();
      expect(screen.getByText("No IOCs registered.")).toBeInTheDocument();
      expect(screen.getByText("No cross-source correlation groups found.")).toBeInTheDocument();
      expect(screen.getByText("AI Security Assistant")).toBeInTheDocument();
    });
  });
});
