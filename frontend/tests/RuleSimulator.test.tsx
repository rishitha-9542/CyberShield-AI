import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import * as detectionApi from "../src/api/detection";
import { DetectionRulesPage } from "../src/features/detection/DetectionRulesPage";

jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({
    user: { id: 1, email: "eng@cs.local", roles: ["security_engineer"] },
    hasPermission: () => true,
  }),
}));

describe("PR #27 Detection Rule Simulator & MITRE Coverage", () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test("renders MITRE coverage and executes dry-run rule simulation", async () => {
    jest.spyOn(detectionApi, "fetchRules").mockResolvedValueOnce({
      success: true,
      data: { rules: [] },
      error: null,
      meta: null,
    });
    jest.spyOn(detectionApi, "fetchMitreCoverageApi").mockResolvedValueOnce({
      success: true,
      data: {
        total_rules: 3,
        enabled_rules: 3,
        tactics: [{ tactic: "Credential Access", total_rules: 2, enabled_rules: 2, techniques: ["T1110"] }],
      },
      error: null,
      meta: null,
    });
    const simSpy = jest.spyOn(detectionApi, "simulateRuleApi").mockResolvedValueOnce({
      success: true,
      data: {
        dry_run: true,
        evaluated_count: 15,
        matched_count: 4,
        matched_events: [],
      },
      error: null,
      meta: null,
    });

    render(
      <MemoryRouter>
        <DetectionRulesPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Credential Access: 2/2 enabled")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText("Dry-Run Simulate"));

    await waitFor(() => {
      expect(
        screen.getByText("Dry-Run Simulation: 4 matched out of 15 recent events (no alerts created).")
      ).toBeInTheDocument();
    });
    expect(simSpy).toHaveBeenCalledTimes(1);
  });
});
