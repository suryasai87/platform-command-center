import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import HowItWorks from "./HowItWorks";

const RESOURCES = {
  items: [
    { group: "Lakebase", label: "Project", url: "https://ws.example.com/lakebase/projects/platform-command-center", detail: "platform-command-center" },
    { group: "Lakebase", label: "Database", url: null, detail: "databricks_postgres" },
    { group: "Unity Catalog", label: "Gold schema (row-filtered history)", url: "https://ws.example.com/explore/data/main/platform_cc", detail: "main.platform_cc" },
    { group: "Jobs", label: "Collect job (reconciliation)", url: "https://ws.example.com/jobs/42", detail: "platform-command-center-collect" },
    { group: "Compute", label: "SQL warehouse", url: "https://ws.example.com/sql/warehouses/abc", detail: "abc" },
  ],
  groups: ["Lakebase", "Unity Catalog", "Jobs", "Compute"],
  workspace_host: "https://ws.example.com",
  note: "Links open in a new tab and use your own permissions.",
};

describe("How It Works", () => {
  it("renders the animated flow, the steps legend, the pillars and Where it runs with new-tab links", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/platform/resources": RESOURCES });
    renderWithApp(<HowItWorks />);
    expect(screen.getByRole("heading", { level: 1, name: "How It Works" })).toBeInTheDocument();
    const flow = screen.getByTestId("flow-diagram");
    expect(within(flow).getAllByTestId("flow-lane").map((l) => l.textContent)).toEqual([
      expect.stringContaining("Sources"), expect.stringContaining("Collect"), expect.stringContaining("Store"),
      expect.stringContaining("Decide"), expect.stringContaining("Act")]);
    expect(within(flow).getAllByTestId("flow-node")).toHaveLength(17);
    expect(within(flow).getAllByTestId("flow-edge").length).toBeGreaterThanOrEqual(18);
    expect(flow).toHaveTextContent("Fast-lane poller · 2 min");
    expect(flow).toHaveTextContent("Lakebase pcc_serving");
    expect(within(screen.getByTestId("flow-steps")).getAllByRole("button")).toHaveLength(10);
    for (const p of ["visibility", "traceability", "intelligence", "alerting", "actionability", "accountability"]) {
      expect(screen.getByTestId(`pillar-${p}`)).toBeInTheDocument();
    }
    expect(within(screen.getByTestId("pillar-accountability")).getByRole("link", { name: /Audit Trail/ })).toHaveAttribute("href", "/audit");

    const where = await screen.findByTestId("where-it-runs");
    await waitFor(() => expect(within(where).getAllByTestId("where-group")).toHaveLength(4));
    const links = within(where).getAllByTestId("where-link");
    expect(links).toHaveLength(4);
    for (const a of links) {
      expect(a).toHaveAttribute("target", "_blank");
      expect(a).toHaveAttribute("rel", "noreferrer");
    }
    expect(links[0]).toHaveAttribute("href", "https://ws.example.com/lakebase/projects/platform-command-center");
    expect(within(where).getByTestId("where-value")).toHaveTextContent("databricks_postgres");
    expect(where).toHaveTextContent("uses your own permissions");
    expect(screen.getAllByTestId("source-pill")[0]).toHaveAttribute("data-source", "live");
  });

  it.each([
    ["a 500", { __status: 500, __body: { detail: "boom", code: "internal" } }],
    ["a network failure", { __reject: true }],
    ["a 404", { __status: 404, __body: { detail: "Not Found" } }],
  ])("survives %s from the resources call", async (_name, failure) => {
    stubFetch({ "/api/me": meFixture(), "/api/platform/resources": failure });
    renderWithApp(<HowItWorks />);
    expect(await screen.findByTestId("where-it-runs-unavailable")).toHaveTextContent("Deployment links are not available right now");
    expect(screen.getByTestId("flow-diagram")).toBeInTheDocument();
    expect(screen.queryByTestId("where-link")).not.toBeInTheDocument();
    expect(screen.queryByTestId("error-boundary")).not.toBeInTheDocument();
  });

  it("an empty resources list renders the unavailable note, not an empty panel", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/platform/resources": { items: [], groups: [] } });
    renderWithApp(<HowItWorks />);
    expect(await screen.findByTestId("where-it-runs-unavailable")).toBeInTheDocument();
  });

  it("a step spotlights its boxes and dims the rest; clicking again clears it", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/platform/resources": RESOURCES });
    renderWithApp(<HowItWorks />);
    fireEvent.click(screen.getByTestId("step-9"));
    const lit = (id: string) => screen.getByTestId("flow-diagram").querySelector(`[data-node="${id}"]`)!.getAttribute("data-lit");
    expect(lit("token")).toBe("true");
    expect(lit("executor")).toBe("true");
    expect(lit("sys")).toBe("false");
    expect(screen.getByTestId("step-9")).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByTestId("step-9"));
    expect(lit("token")).toBeNull();
  });

  it("shows the deployment's execution mode and approval policy, falling back to the documented defaults", async () => {
    stubFetch({ "/api/me": meFixture({ execution_mode: "dry_run" }), "/api/platform/resources": RESOURCES });
    const { unmount } = renderWithApp(<HowItWorks />);
    await waitFor(() => expect(screen.getByTestId("execution-mode")).toHaveTextContent("dry-run everywhere"));
    expect(screen.getByTestId("approval-rules")).toHaveTextContent("A second approver (not the requester), or break-glass self-approval");
    expect(screen.getByTestId("safety-approval")).toHaveTextContent("Default policy shown");
    unmount();

    stubFetch({ "/api/me": meFixture(), "/api/platform/resources": RESOURCES,
      "/api/admin/approval-policy": env({ items: [{ risk: "low", approvals_required: 0, allow_break_glass: false, allow_self: true },
        { risk: "critical", approvals_required: 2, allow_break_glass: false, allow_self: false }] }) });
    renderWithApp(<HowItWorks />);
    await waitFor(() => expect(screen.getByTestId("approval-rules")).toHaveTextContent("2 approvers (not the requester)"));
    expect(screen.getByTestId("safety-approval")).toHaveTextContent("This deployment's approval policy");
    expect(screen.getByTestId("execution-mode")).toHaveTextContent("live on sandbox only");
  });
});
