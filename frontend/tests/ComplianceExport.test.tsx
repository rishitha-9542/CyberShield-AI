import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { ComplianceFrameworksPage } from "../src/features/enterprise/ComplianceFrameworksPage";
import * as enterpriseApi from "../src/api/enterprise";

jest.mock("../src/api/enterprise");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("ComplianceFrameworksPage export", () => {
  it("triggers CSV export via exportComplianceControlsApi", async () => {
    (enterpriseApi.fetchComplianceFrameworks as jest.Mock).mockResolvedValue({
      items: [
        {
          framework_id: 1,
          code: "ISO27001",
          name: "ISO/IEC 27001",
          score_percentage: 80,
          total_controls: 5,
          assessed_controls: 4,
          compliant_controls: 4,
          automated_verified_controls_count: 1,
          open_gaps_count: 1,
          methodology: "weighted",
          disclaimer: "internal",
        },
      ],
    });
    (enterpriseApi.fetchFrameworkControls as jest.Mock).mockResolvedValue({ controls: [] });
    (enterpriseApi.exportComplianceControlsApi as jest.Mock).mockResolvedValue(
      new Blob(["id,control_code\n1,A.5.1\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-comp");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <ComplianceFrameworksPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(enterpriseApi.exportComplianceControlsApi).toHaveBeenCalledWith(1, "csv");
    });
  });
});
