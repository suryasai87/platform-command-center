import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Optimization from "./Optimization";
import { inventory, jobs, recs } from "./lib/testFixtures";

const admin = { "/api/me": meFixture() };
const viewer = { "/api/me": meFixture({ email: "v@example.com", roles: ["viewer"], is_platform_admin: false, admin_source: null }) };
const base = {
  ...admin,
  "/api/cost/optimization": env({ items: recs, total: recs.length, total_est_monthly_savings: 4842, facets: {} }),
  "/api/cost/inventory": env({ items: inventory }),
  "/api/cost/jobs": env({ items: jobs }),
};

describe("Optimization", () => {
  it("groups recommendations by type with estimate-labelled savings and the method on hover", async () => {
    stubFetch(base);
    renderWithApp(<Optimization />, { route: "/cost/optimization", path: "/cost/optimization" });
    const groups = await screen.findAllByTestId("rec-group");
    expect(groups.length).toBe(4);
    expect(groups[0]).toHaveTextContent("No auto-termination");
    expect(within(groups[0]).getByTestId("group-savings")).toHaveTextContent("$3,150/mo");
    expect(within(screen.getByTestId("kpi-total-savings")).getByTestId("kpi-value")).toHaveTextContent("$4,842");
    expect(within(screen.getByTestId("kpi-total-savings")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "estimate");
    const savings = within(groups[0]).getByTestId("rec-savings");
    const badge = within(savings).getByTestId("basis-badge");
    expect(badge).toHaveAttribute("data-basis", "estimate");
    fireEvent.mouseEnter(badge.parentElement!);
    expect(await screen.findByTestId("basis-method")).toHaveTextContent("idle GPU hours × DBU rate");
  });

  it("offers the governed fix: dry-run for normal objects, live only for the sandbox; advisory recs have none", async () => {
    stubFetch(base);
    renderWithApp(<Optimization />, { route: "/cost/optimization", path: "/cost/optimization" });
    await screen.findAllByTestId("rec-group");
    const row = (id: string) => screen.getAllByTestId("rec-row").find((r) => r.getAttribute("data-rec") === id)!;
    expect(within(row("rec-gpu")).getByTestId("governed-action")).toHaveAttribute("data-mode", "dry_run");
    expect(within(row("rec-gpu")).getByTestId("remediate-button")).toHaveTextContent("DRY-RUN");
    expect(within(row("rec-gpu")).getByTestId("remediate-button")).toHaveAttribute("data-action", "cluster_set_autotermination");
    expect(within(row("rec-sbx")).getByTestId("governed-action")).toHaveAttribute("data-mode", "live");
    expect(within(row("rec-sbx")).getByTestId("remediate-button")).toHaveTextContent("LIVE");
    expect(within(row("rec-ap")).queryByTestId("governed-action")).not.toBeInTheDocument();
    expect(row("rec-ap")).toHaveTextContent("advisory");
  });

  it("dismiss needs a note and posts the state", async () => {
    const { calls, bodies } = stubFetch({ ...base, "/api/cost/optimization/rec-idle/state": { rec_id: "rec-idle", status: "dismissed" } });
    renderWithApp(<Optimization />, { route: "/cost/optimization", path: "/cost/optimization" });
    await screen.findAllByTestId("rec-group");
    const row = screen.getAllByTestId("rec-row").find((r) => r.getAttribute("data-rec") === "rec-idle")!;
    fireEvent.click(within(row).getByTestId("rec-dismiss"));
    const confirm = screen.getByTestId("rec-state-modal-confirm");
    expect(confirm).toBeDisabled();
    fireEvent.change(screen.getByTestId("rec-state-modal-reason"), { target: { value: "cluster is being decommissioned" } });
    fireEvent.click(confirm);
    await waitFor(() => expect(calls).toContain("POST /api/cost/optimization/rec-idle/state"));
    expect(bodies[calls.indexOf("POST /api/cost/optimization/rec-idle/state")]).toEqual({ status: "dismissed", note: "cluster is being decommissioned" });
  });

  it("accept works without a note", async () => {
    const { calls, bodies } = stubFetch({ ...base, "/api/cost/optimization/rec-gpu/state": { rec_id: "rec-gpu", status: "accepted" } });
    renderWithApp(<Optimization />, { route: "/cost/optimization", path: "/cost/optimization" });
    await screen.findAllByTestId("rec-group");
    const row = screen.getAllByTestId("rec-row").find((r) => r.getAttribute("data-rec") === "rec-gpu")!;
    fireEvent.click(within(row).getByTestId("rec-accept"));
    fireEvent.click(screen.getByTestId("rec-state-modal-confirm"));
    await waitFor(() => expect(calls).toContain("POST /api/cost/optimization/rec-gpu/state"));
    expect(bodies[calls.indexOf("POST /api/cost/optimization/rec-gpu/state")]).toEqual({ status: "accepted", note: null });
  });

  it("opens the evidence drawer from a deep link", async () => {
    stubFetch(base);
    renderWithApp(<Optimization />, { route: "/cost/optimization?rec=rec-gpu", path: "/cost/optimization" });
    const detail = await screen.findByTestId("rec-detail");
    expect(detail).toHaveTextContent("Fix is a dry-run — no change made");
    expect(within(detail).getByTestId("rec-method")).toHaveTextContent("idle GPU hours × DBU rate × list price × 4.3 weeks");
    expect(within(detail).getByTestId("rec-evidence-kv")).toHaveTextContent("idle running hours 7d");
  });

  it("viewers see the plan button but cannot change state", async () => {
    stubFetch({ ...base, ...viewer });
    renderWithApp(<Optimization />, { route: "/cost/optimization", path: "/cost/optimization" });
    await screen.findAllByTestId("rec-group");
    await waitFor(() => expect(screen.getAllByTestId("rec-accept")[0]).toBeDisabled());
    expect(screen.getAllByTestId("remediate-button")[0]).toBeEnabled();
  });

  it("inventory tab: idle filter refetches; jobs tab labels failed-run spend as an estimate", async () => {
    const { calls } = stubFetch(base);
    renderWithApp(<Optimization />, { route: "/cost/optimization?tab=inventory", path: "/cost/optimization" });
    const inv = await screen.findByTestId("inventory-table");
    expect(within(inv).getByText("gpu-dev-a100")).toBeInTheDocument();
    expect(within(inv).getByText("off")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("idle-toggle"));
    await waitFor(() => expect(calls.some((c) => c.startsWith("GET /api/cost/inventory?idle=true"))).toBe(true));
    fireEvent.click(screen.getByTestId("tab-jobs"));
    const jt = await screen.findByTestId("jobs-table");
    const headerBases = within(jt.querySelector("thead")!).getAllByTestId("basis-badge").map((b) => b.getAttribute("data-basis"));
    expect(headerBases).toEqual(["billed", "estimate"]);
    expect(within(screen.getByTestId("kpi-failed-spend")).getByTestId("kpi-value")).toHaveTextContent("$70.00");
    expect(screen.getByTestId("kpi-ap-jobs")).toHaveTextContent("1");
  });

  it("empty + error", async () => {
    stubFetch({ ...base, "/api/cost/optimization": env({ items: [], total: 0, total_est_monthly_savings: 0 }) });
    const { unmount } = renderWithApp(<Optimization />, { route: "/cost/optimization", path: "/cost/optimization" });
    expect(await screen.findByText("No open recommendations")).toBeInTheDocument();
    unmount();
    stubFetch(admin);
    renderWithApp(<Optimization />, { route: "/cost/optimization", path: "/cost/optimization" });
    expect(await screen.findByTestId("api-unavailable")).toHaveTextContent("/api/cost/optimization");
  });
});
