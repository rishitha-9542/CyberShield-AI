import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { PlaybooksPage } from "../src/features/soc/PlaybooksPage";
import * as playbooksApi from "../src/api/playbooks";

jest.mock("../src/api/playbooks");

describe("PlaybooksPage", () => {
  it("renders defensive response playbooks from the API", async () => {
    (playbooksApi.fetchPlaybooks as jest.Mock).mockResolvedValue([
      {
        id: 1,
        code: "PB-CRED-001",
        title: "Brute-Force & Credential Compromise Triage",
        category: "credential_compromise",
        severity_scope: "high",
        description: "Defensive checklist for investigating authentication anomalies.",
        steps_json: [
          {
            step_number: 1,
            title: "Verify source IP and account scope",
            guidance: "Inspect normalized auth events.",
            required: true,
          },
        ],
        is_active: true,
      },
    ]);

    render(
      <MemoryRouter>
        <PlaybooksPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("PB-CRED-001")).toBeInTheDocument();
    });
    expect(
      screen.getByText("Brute-Force & Credential Compromise Triage")
    ).toBeInTheDocument();
    expect(screen.getByText(/Verify source IP and account scope/i)).toBeInTheDocument();
  });
});
