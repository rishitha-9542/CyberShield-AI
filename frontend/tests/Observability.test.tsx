import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import * as obsApi from "../src/api/observability";
import { SystemObservabilityPage } from "../src/features/enterprise/SystemObservabilityPage";

describe("PR #30 SystemObservabilityPage", () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test("renders metrics, Beat schedules, task runs, and handles retry", async () => {
    const spy = jest
      .spyOn(obsApi, "fetchObservabilityMetrics")
      .mockRejectedValueOnce(new Error("Offline"))
      .mockResolvedValueOnce({
        api: {
          requests_total: 42,
          errors_4xx_total: 1,
          errors_5xx_total: 0,
          avg_latency_ms: 12.4,
          p95_latency_ms: 28.9,
        },
        database: { status: "healthy", latency_ms: 1.5 },
        redis: { status: "healthy", latency_ms: 0.8 },
        workers: {
          broker_reachable: true,
          workers_responding: 2,
          beat_schedule: ["threat-intel-periodic-sync", "integrations-periodic-sync"],
          task_runs: { completed: 5, retrying: 0, dead_letter: 0 },
        },
        ingestion: { total_events: 150, events_last_24h: 150, total_batches: 3 },
        ml: { model_versions: 1, anomaly_evaluations: 20 },
        integrations: { total: 2, healthy: 2 },
      });

    jest.spyOn(obsApi, "fetchBackgroundTaskRuns").mockResolvedValue({
      items: [
        {
          id: 1,
          task_name: "webhook.deliver",
          idempotency_key: "webhook:1:dlv-1",
          status: "completed",
          attempts: 1,
          max_retries: 3,
          error_message: null,
          completed_at: "2026-12-18T04:00:00Z",
        },
      ],
    });

    render(
      <MemoryRouter>
        <SystemObservabilityPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Failed to load system observability metrics")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText("Retry"));

    await waitFor(() => {
      expect(screen.getByText("12.4ms / 28.9ms")).toBeInTheDocument();
      expect(screen.getByText("2 online")).toBeInTheDocument();
      expect(screen.getByText("threat-intel-periodic-sync")).toBeInTheDocument();
      expect(screen.getByText("webhook.deliver")).toBeInTheDocument();
    });
    expect(spy).toHaveBeenCalledTimes(2);
  });
});
