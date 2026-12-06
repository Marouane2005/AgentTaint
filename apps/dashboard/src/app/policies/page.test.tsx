import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mockApi } from "@/test/mockApi";
import PoliciesPage from "./page";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const NOTE = "Activation is recorded here. The proxy reads its policy file at startup.";
const DIFF = "--- v1\n+++ v2\n@@ -1 +1,2 @@\n engine: cedar\n+confirm_untrusted_influence: true\n";

function versions(active: number, demo = false) {
  return {
    demo,
    name: "default",
    active_version: active,
    note: NOTE,
    versions: [2, 1].map((v) => ({
      name: "default",
      version: v,
      note: v === 2 ? "Confirm untrusted influence" : "Baseline",
      author: "marouane",
      created_at: `2026-12-0${v}T09:00:00+00:00`,
      active: v === active,
      content: v === 2 ? "engine: cedar\nconfirm_untrusted_influence: true\n" : "engine: cedar\n",
      diff: v === 2 ? DIFF : "+engine: cedar\n",
    })),
  };
}

const LIST = (demo = false) => ({
  body: {
    demo,
    note: NOTE,
    policies: [{ name: "default", active_version: 2, latest_version: 2, versions: 2, updated_at: "2026-12-02T09:00:00+00:00" }],
  },
});

describe("Policies page", () => {
  it("lists versions newest first, with the diff against the previous one", async () => {
    mockApi({ "/policies/default/versions": { body: versions(2) }, "/api/v1/pro/policies": LIST() });
    render(<PoliciesPage />);
    const region = await screen.findByRole("region", { name: "Versions of default" });
    const items = await within(region).findAllByRole("listitem");
    expect(items[0]).toHaveTextContent("v2");
    expect(items[0]).toHaveTextContent("Active");
    expect(items[1]).toHaveTextContent("v1");
    fireEvent.click(within(items[0]).getByRole("button", { name: "View diff" }));
    const diff = within(items[0]).getByLabelText("Changes in default v2");
    expect(diff).toHaveTextContent("+confirm_untrusted_influence: true");
    expect(diff.querySelector(".diff-add")).not.toBeNull();
    fireEvent.click(within(items[0]).getByRole("button", { name: "Full policy" }));
    expect(within(items[0]).getByLabelText("default v2 content")).toHaveTextContent("engine: cedar");
    expect(screen.getByText(/does not reload the proxy/)).toBeInTheDocument();
  });

  it("asks for confirmation before a rollback and records it", async () => {
    let active = 2;
    const api = mockApi({
      "/activate/1": () => {
        active = 1;
        return { body: { name: "default", active_version: 1, latest_version: 2, versions: 2, updated_at: null, note: NOTE } };
      },
      "/policies/default/versions": () => ({ body: versions(active) }),
      "/api/v1/pro/policies": LIST(),
    });
    render(<PoliciesPage />);
    const region = await screen.findByRole("region", { name: "Versions of default" });
    fireEvent.click(await within(region).findByRole("button", { name: "Roll back to this" }));
    expect(screen.getByRole("alertdialog")).toHaveTextContent("Roll back default v1?");
    expect(api.mock.calls.some((c) => String(c[0]).includes("/activate/"))).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alertdialog")).toBeNull();

    fireEvent.click(within(region).getByRole("button", { name: "Roll back to this" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm rollback" }));
    expect(await screen.findByText(/default v1 is now recorded as active/)).toBeInTheDocument();
    const call = api.mock.calls.find((c) => String(c[0]).includes("/activate/1"));
    expect((call?.[1] as RequestInit).method).toBe("POST");
    await waitFor(() => expect(within(region).getAllByRole("listitem")[1]).toHaveTextContent("Active"));
  });

  it("shows server validation errors inline and keeps what was typed", async () => {
    const api = mockApi({
      "/api/v1/pro/policies/default/versions": { body: versions(2) },
      "/api/v1/pro/policies": (url, init) =>
        init?.method === "POST"
          ? { status: 422, body: { detail: "invalid policy: unknown engine 'nope'" } }
          : LIST().body && LIST(),
    });
    render(<PoliciesPage />);
    await screen.findByRole("region", { name: "Versions of default" });
    fireEvent.change(screen.getByLabelText("Policy name"), { target: { value: "default" } });
    fireEvent.change(screen.getByLabelText("Policy file contents (YAML)"), { target: { value: "engine: nope" } });
    fireEvent.change(screen.getByLabelText("Approver token"), { target: { value: "tok" } });
    fireEvent.click(screen.getByRole("button", { name: "Validate and save version" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("invalid policy: unknown engine 'nope'");
    expect(screen.getByLabelText("Policy file contents (YAML)")).toHaveValue("engine: nope");
    expect(screen.getByLabelText("Policy file contents (YAML)")).toHaveAttribute("aria-invalid", "true");
    const post = api.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === "POST");
    expect((post?.[1] as RequestInit).headers).toMatchObject({ "X-AgentTaint-Approver": "tok" });
    expect(JSON.parse(String((post?.[1] as RequestInit).body))).toMatchObject({ name: "default", content: "engine: nope" });
  });

  it("saves a valid version and opens its diff", async () => {
    let saved = false;
    mockApi({
      "/policies/default/versions": () => ({ body: versions(2) }),
      "/api/v1/pro/policies": (_u, init) => {
        if (init?.method === "POST") {
          saved = true;
          return { status: 201, body: { name: "default", version: 3 } };
        }
        return LIST();
      },
    });
    render(<PoliciesPage />);
    await screen.findByRole("region", { name: "Versions of default" });
    fireEvent.change(screen.getByLabelText("Policy name"), { target: { value: "default" } });
    fireEvent.change(screen.getByLabelText("Policy file contents (YAML)"), { target: { value: "engine: cedar" } });
    fireEvent.click(screen.getByRole("button", { name: "Validate and save version" }));
    expect(await screen.findByText(/Saved default v3\. It is not active yet\./)).toBeInTheDocument();
    expect(saved).toBe(true);
  });

  it("is read-only in the demo", async () => {
    mockApi({ "/policies/default/versions": { body: versions(2, true) }, "/api/v1/pro/policies": LIST(true) });
    render(<PoliciesPage />);
    expect(await screen.findByText(/Public demo: read-only preview/)).toBeInTheDocument();
    const region = await screen.findByRole("region", { name: "Versions of default" });
    expect(await within(region).findByRole("button", { name: "Roll back to this" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Validate and save version" })).toBeDisabled();
    expect(screen.getByLabelText("Policy file contents (YAML)")).toBeDisabled();
  });

  it("invites the first upload when nothing is stored", async () => {
    mockApi({ "/api/v1/pro/policies": { body: { demo: false, note: NOTE, policies: [] } } });
    render(<PoliciesPage />);
    expect(await screen.findByText(/No policy stored yet/)).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: /Versions of/ })).toBeNull();
  });
});
