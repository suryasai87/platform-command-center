import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import { budgets, costOverview, securityOverview } from "../cost/lib/testFixtures";
import { buildAttention } from "./attention";
import CommandCenter from "./CommandCenter";

const me = { "/api/me": meFixture() };
const alerts = [{ alert_id: "al-1", category: "security", severity: "critical", title: "MANAGE granted on patients_pii_demo", status: "open", identity: "pcc-sandbox-contractor-bot" }];
const health = { status: "ok", app_name: "pcc", version: "0.1.0", execution_mode: "sandbox_live", sources: { lakebase: true, warehouse: true, synthetic: true },
  modules: { security: { mounted: true }, alerts: { mounted: true }, remediation: { mounted: true }, cost: { mounted: true } } };
const full = {
  ...me,
  "/api/overview/security": env(securityOverview),
  "/api/overview/cost": env(costOverview, "warehouse"),
  "/api/cost/budgets": env({ items: budgets }),
  "/api/alerts": env({ items: alerts, total: 1 }),
  "/api/security/overview": env({ ...securityOverview, findings_trend: [
    { collected_at: "2026-12-07T06:00:00Z", critical: 4, high: 10 }, { collected_at: "2026-12-08T06:00:00Z", critical: 3, high: 9 }] }),
  "/api/coverage": env({ items: [], summary: { live: 12, partial: 3, not_available: 4 } }),
  "/api/health": health,
};

describe("Command Center", () => {
  it("calls both overviews and renders the headline strip with basis labels", async () => {
    const { calls } = stubFetch(full);
    renderWithApp(<CommandCenter />);
    const posture = await screen.findByTestId("kpi-posture");
    expect(within(posture).getByTestId("kpi-value")).toHaveTextContent("72 · C");
    expect(calls).toEqual(expect.arrayContaining(["GET /api/overview/security", "GET /api/overview/cost"]));
    expect(within(screen.getByTestId("kpi-critical")).getByTestId("kpi-value")).toHaveTextContent("2");
    expect(within(screen.getByTestId("kpi-approvals")).getByTestId("kpi-value")).toHaveTextContent("3");
    const mtd = await screen.findByTestId("kpi-mtd-budget");
    expect(within(mtd).getByTestId("basis-badge")).toHaveAttribute("data-basis", "billed");
    await waitFor(() => expect(mtd).toHaveTextContent("31% of $40.0k budget"));
    expect(within(screen.getByTestId("kpi-projected")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "estimate");
    expect(within(screen.getByTestId("kpi-savings")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "estimate");
    // mixed tiers → the most degraded one is shown
    expect(screen.getByTestId("source-pill")).toHaveAttribute("data-source", "warehouse");
  });

  it("merges findings, alerts, budgets, anomalies and recs into one ranked list with actions", async () => {
    stubFetch(full);
    renderWithApp(<CommandCenter />);
    await waitFor(() => expect(screen.getAllByTestId("attention-item").some((i) => i.getAttribute("data-kind") === "alert")).toBe(true));
    const items = screen.getAllByTestId("attention-item");
    const kinds = items.map((i) => i.getAttribute("data-kind"));
    expect(kinds.slice(0, 2).sort()).toEqual(["alert", "finding"]); // the two criticals (security first)
    expect(kinds).toEqual(expect.arrayContaining(["budget", "anomaly", "recommendation"]));
    const finding = items.find((i) => i.getAttribute("data-kind") === "finding")!;
    expect(within(finding).getByTestId("remediate-button")).toHaveAttribute("data-action", "uc_revoke");
    expect(within(finding).getByTestId("attention-open")).toHaveAttribute("href", "/security/findings/f-crit");
    const budget = items.find((i) => i.getAttribute("data-kind") === "budget" && i.textContent?.includes("ML workspace"))!;
    expect(within(budget).getByTestId("basis-badge")).toHaveAttribute("data-basis", "billed");
    const rec = items.find((i) => i.getAttribute("data-kind") === "recommendation")!;
    expect(within(rec).getByTestId("basis-badge")).toHaveAttribute("data-basis", "estimate");
  });

  it("shows trends, freshness and coverage, and the priority rail from what is answering", async () => {
    stubFetch(full);
    renderWithApp(<CommandCenter />);
    expect(await screen.findByTestId("coverage-summary")).toHaveTextContent("12 live");
    await waitFor(() => expect(screen.getAllByTestId("priority-stage").map((s) => s.getAttribute("data-state"))).toEqual(["live", "live", "live", "live", "live", "live", "live"]));
    expect(screen.getByTestId("priority-rail")).toHaveTextContent("Security visibility");
    expect(screen.getByTestId("priority-rail")).toHaveTextContent("Predictive intelligence");
    expect(within(screen.getByTestId("security-trend")).getByTestId("sparkline")).toBeInTheDocument();
    expect(screen.getByTestId("security-trend-now")).toHaveTextContent("12");
  });

  it("trends the total when snapshots carry no severity split (unknown is not zero)", async () => {
    stubFetch({ ...full, "/api/security/overview": env({ ...securityOverview, findings_trend: [
      { collected_at: "2026-12-07T06:00:00Z", critical: null, high: null, total: 22 }, { collected_at: "2026-12-08T06:00:00Z", critical: null, high: null, total: 25 }] }) });
    renderWithApp(<CommandCenter />);
    expect(await screen.findByTestId("security-trend-now")).toHaveTextContent("25");
    expect(screen.getByTestId("security-trend")).toHaveTextContent("no severity split recorded");
  });

  it("keeps the security half when the cost overview is missing", async () => {
    stubFetch({ ...me, "/api/overview/security": env(securityOverview) });
    renderWithApp(<CommandCenter />);
    expect(await screen.findByTestId("kpi-posture")).toBeInTheDocument();
    expect(await screen.findByTestId("api-unavailable")).toHaveTextContent("/api/overview/cost");
    await waitFor(() => expect(screen.getAllByTestId("attention-item").length).toBeGreaterThan(0));
    const states = screen.getAllByTestId("priority-stage").map((s) => s.getAttribute("data-state"));
    expect(states.slice(4)).toEqual(["off", "off", "off"]);
    expect(screen.getByTestId("attention-gaps")).toHaveTextContent("critical alerts");
  });

  it("keeps the cost half when the security overview is missing", async () => {
    stubFetch({ ...me, "/api/overview/cost": env(costOverview) });
    renderWithApp(<CommandCenter />);
    expect(await screen.findByTestId("kpi-mtd-budget")).toBeInTheDocument();
    expect(await screen.findByTestId("api-unavailable")).toHaveTextContent("/api/overview/security");
    expect(screen.queryByTestId("kpi-posture")).not.toBeInTheDocument();
  });

  it("never goes blank with nothing answering", async () => {
    stubFetch(me);
    renderWithApp(<CommandCenter />);
    expect(await screen.findByText("Nothing to rank yet")).toBeInTheDocument();
    expect(screen.getAllByTestId("api-unavailable")).toHaveLength(2);
    expect(screen.getByTestId("priority-rail")).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1, name: "Command Center" })).toBeInTheDocument();
  });

  it("network failure shows retryable errors", async () => {
    stubFetch({ ...me, "/api/overview/security": { __reject: true }, "/api/overview/cost": { __reject: true } });
    renderWithApp(<CommandCenter />);
    await waitFor(() => expect(screen.getAllByTestId("error-state")).toHaveLength(2));
  });

  it("ranks by severity, security before cost, then dollar impact", () => {
    const list = buildAttention({
      findings: [{ finding_id: "f", severity: "high", title: "sec high" }],
      alerts: [],
      budgets: [budgets[1]],
      recs: [{ rec_id: "r1", rec_type: "X", severity: "high", title: "cost high small", est_monthly_savings: 10 }, { rec_id: "r2", rec_type: "X", severity: "high", title: "cost high big", est_monthly_savings: 900 }],
      anomaliesOpen: 0,
    });
    expect(list.map((i) => i.title)).toEqual(["sec high", "Budget “ML workspace” breached", "cost high big", "cost high small"]);
  });
});
