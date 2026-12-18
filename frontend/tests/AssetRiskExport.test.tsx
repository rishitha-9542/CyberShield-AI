import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AssetRiskPage } from "../src/features/enterprise/AssetRiskPage";
import * as enterpriseApi from "../src/api/enterprise";

jest.mock("../src/api/enterprise");
jest.mock("../src/context/AuthContext", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

describe("AssetRiskPage export", () => {
  it("triggers CSV export via exportAssetRiskApi", async () => {
    (enterpriseApi.fetchAssetRiskProfiles as jest.Mock).mockResolvedValue({ items: [] });
    (enterpriseApi.exportAssetRiskApi as jest.Mock).mockResolvedValue(
      new Blob(["id,asset_identifier\n1,db-prod-01\n"], { type: "text/csv" })
    );

    window.URL.createObjectURL = jest.fn(() => "blob:mock-asset");
    window.URL.revokeObjectURL = jest.fn();

    render(
      <MemoryRouter>
        <AssetRiskPage />
      </MemoryRouter>
    );

    const btn = await screen.findByRole("button", { name: /Export CSV/i });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(enterpriseApi.exportAssetRiskApi).toHaveBeenCalledWith({
        format: "csv",
      });
    });
  });
});
