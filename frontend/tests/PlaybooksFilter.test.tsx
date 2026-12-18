import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { PlaybooksPage } from "../src/features/soc/PlaybooksPage";
import * as playbooksApi from "../src/api/playbooks";

jest.mock("../src/api/playbooks");

describe("PlaybooksPage filtering", () => {
  it("filters playbooks by search query and severity scope", async () => {
    (playbooksApi.fetchPlaybooks as jest.Mock).mockResolvedValue([
      {
        id: 1,
        code: "PB-CRED-001",
        title: "Credential Triage",
        category: "credential_compromise",
        severity_scope: "high",
        description: "Auth triage",
        steps_json: [],
        is_active: true,
      },
      {
        id: 2,
        code: "PB-TI-002",
        title: "IOC Match Investigation",
        category: "network_anomaly",
        severity_scope: "critical",
        description: "TI triage",
        steps_json: [],
        is_active: true,
      },
    ]);

    render(
      <MemoryRouter>
        <PlaybooksPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Credential Triage")).toBeInTheDocument();
    });
    expect(screen.getByText("IOC Match Investigation")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter playbook severity"), {
      target: { value: "critical" },
    });
    expect(screen.queryByText("Credential Triage")).not.toBeInTheDocument();
    expect(screen.getByText("IOC Match Investigation")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter playbook severity"), {
      target: { value: "" },
    });
    fireEvent.change(screen.getByLabelText("Search playbooks"), {
      target: { value: "PB-CRED" },
    });
    expect(screen.getByText("Credential Triage")).toBeInTheDocument();
    expect(screen.queryByText("IOC Match Investigation")).not.toBeInTheDocument();
  });
});
