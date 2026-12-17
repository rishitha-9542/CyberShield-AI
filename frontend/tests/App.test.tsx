import { render, screen } from "@testing-library/react";
import App from "../src/App";

describe("CyberShield AI App Shell", () => {
  it("renders the SOC console title and defensive posture card", () => {
    render(<App />);
    expect(screen.getByText("CyberShield AI")).toBeInTheDocument();
    expect(screen.getByText("Security Operations Center")).toBeInTheDocument();
    expect(screen.getByText("Defensive Only")).toBeInTheDocument();
  });
});
