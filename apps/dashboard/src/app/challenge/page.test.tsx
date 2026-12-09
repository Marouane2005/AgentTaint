import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import ChallengePage from "./page";

afterEach(() => cleanup());

describe("Challenge page", () => {
  it("states the goal and that the tools are mocks", () => {
    render(<ChallengePage />);
    expect(screen.getByRole("heading", { name: "Try to bypass it" })).toBeInTheDocument();
    expect(screen.getByText(/mocked/i)).toBeInTheDocument();
    expect(screen.getByText(/The tools are mocks/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "limitations" })).toHaveAttribute("href", "/limitations");
    expect(screen.getByRole("button", { name: "Run" })).toBeInTheDocument();
  });
});
