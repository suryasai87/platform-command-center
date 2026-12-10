import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Budgets from "./Budgets";
import { parseThresholds, validateBudget } from "./lib/BudgetForm";
import { budgets, costOverview, forecast } from "./lib/testFixtures";

const admin = { "/api/me": meFixture() };
const viewer = { "/api/me": meFixture({ email: "v@example.com", roles: ["viewer"], is_platform_admin: false, admin_source: null }) };
const base = { ...admin, "/api/cost/budgets": env({ items: budgets }), "/api/cost/overview": env(costOverview), "/api/cost/forecast": env(forecast), "/api/cost/explore": env({ group_by: "team", rows: [], series: [] }) };

describe("Budgets", () => {
  it("lists budgets with state chips, billed spend + estimate projection, and the estate forecast", async () => {
    const { calls } = stubFetch(base);
    renderWithApp(<Budgets />, { route: "/cost/budgets", path: "/cost/budgets" });
    const rows = await screen.findAllByTestId("budget-row");
    expect(rows.map((r) => r.getAttribute("data-state"))).toEqual(["at_risk", "breached", "ok"]);
    expect(rows[0]).toHaveTextContent("At risk");
    expect(rows[1]).toHaveTextContent("Breached");
    const badges = within(rows[0]).getAllByTestId("basis-badge").map((b) => b.getAttribute("data-basis"));
    expect(badges).toEqual(["billed", "estimate"]);
    expect(within(rows[0]).getByTestId("projected-marker")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-at-risk")).toHaveTextContent("1");
    expect(screen.getByTestId("kpi-breached")).toHaveTextContent("1");
    expect(await screen.findByTestId("forecast-chart")).toHaveAttribute("data-mode", "cumulative");
    expect(screen.getByTestId("forecast-projected")).toHaveTextContent("$41,800");
    expect(calls).toContain("GET /api/cost/forecast?scope_type=total&scope_key=total");
  });

  it("selecting a workspace budget forecasts that workspace; a team budget says no forecast scope", async () => {
    const { calls } = stubFetch({ ...base, "/api/cost/budgets": env({ items: [...budgets, { ...budgets[2], budget_id: "b-team", name: "Data eng team", scope_type: "team", scope_value: "data-eng" }] }) });
    renderWithApp(<Budgets />, { route: "/cost/budgets", path: "/cost/budgets" });
    fireEvent.click(await screen.findByRole("button", { name: /ML workspace/ }));
    await waitFor(() => expect(calls).toContain("GET /api/cost/forecast?scope_type=workspace&scope_key=2002"));
    fireEvent.click(screen.getByRole("button", { name: /Data eng team/ }));
    expect(await screen.findByText("No forecast for this scope")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("radio", { name: "Daily" }));
  });

  it("validates the form before posting", async () => {
    const { calls } = stubFetch(base);
    renderWithApp(<Budgets />, { route: "/cost/budgets", path: "/cost/budgets" });
    fireEvent.click(await screen.findByTestId("budget-new"));
    fireEvent.change(screen.getByTestId("budget-scope-type"), { target: { value: "workspace" } });
    fireEvent.change(screen.getByTestId("budget-thresholds"), { target: { value: "50, 500" } });
    fireEvent.change(screen.getByTestId("budget-owner"), { target: { value: "not-an-email" } });
    fireEvent.click(screen.getByTestId("budget-save"));
    expect(await screen.findByTestId("err-name")).toHaveTextContent("Give the budget a name.");
    expect(screen.getByTestId("err-scope_value")).toBeInTheDocument();
    expect(screen.getByTestId("err-amount")).toBeInTheDocument();
    expect(screen.getByTestId("err-thresholds")).toBeInTheDocument();
    expect(screen.getByTestId("err-owner_email")).toBeInTheDocument();
    expect(calls.some((c) => c.startsWith("POST"))).toBe(false);
  });

  it("creates a budget with the parsed body and reloads the list", async () => {
    const { calls, bodies } = stubFetch({
      ...base,
      "/api/cost/budgets": (_u: string, init?: RequestInit) => (init?.method === "POST" ? { budget_id: "b-new", name: "ML", scope_type: "workspace", amount_usd: 5000, version: 1 } : env({ items: budgets })),
    });
    renderWithApp(<Budgets />, { route: "/cost/budgets", path: "/cost/budgets" });
    fireEvent.click(await screen.findByTestId("budget-new"));
    fireEvent.change(screen.getByTestId("budget-name"), { target: { value: "ML" } });
    fireEvent.change(screen.getByTestId("budget-scope-type"), { target: { value: "workspace" } });
    fireEvent.change(screen.getByTestId("budget-scope-value"), { target: { value: "2002" } });
    fireEvent.change(screen.getByTestId("budget-amount"), { target: { value: "5000" } });
    fireEvent.change(screen.getByTestId("budget-thresholds"), { target: { value: "100, 50 80" } });
    fireEvent.click(screen.getByTestId("budget-save"));
    expect(await screen.findByTestId("budget-notice")).toHaveTextContent("Budget “ML” saved.");
    const i = calls.indexOf("POST /api/cost/budgets");
    expect(i).toBeGreaterThan(-1);
    expect(bodies[i]).toEqual({ name: "ML", scope_type: "workspace", scope_value: "2002", period: "month", amount_usd: 5000, thresholds: [50, 80, 100], owner_email: null });
  });

  it("a 409 on edit shows the conflict and a reload prompt instead of overwriting", async () => {
    const { calls, bodies } = stubFetch({
      ...base,
      "/api/cost/budgets/b-ml": { __status: 409, __body: { detail: "budget b-ml is at version 2, you edited version 1", code: "stale" } },
    });
    renderWithApp(<Budgets />, { route: "/cost/budgets", path: "/cost/budgets" });
    const rows = await screen.findAllByTestId("budget-row");
    fireEvent.click(within(rows[1]).getByTestId("budget-edit"));
    fireEvent.change(screen.getByTestId("budget-amount"), { target: { value: "3500" } });
    fireEvent.click(screen.getByTestId("budget-save"));
    const conflict = await screen.findByTestId("budget-conflict");
    expect(conflict).toHaveTextContent("Someone else changed this budget.");
    expect(conflict).toHaveTextContent("version 2");
    const put = calls.indexOf("PUT /api/cost/budgets/b-ml");
    expect(bodies[put]).toMatchObject({ amount_usd: 3500, version: 1 });
    expect(screen.getByTestId("budget-save")).toBeDisabled();
    const before = calls.filter((c) => c === "GET /api/cost/budgets").length;
    fireEvent.click(screen.getByTestId("budget-reload"));
    await waitFor(() => expect(calls.filter((c) => c === "GET /api/cost/budgets").length).toBe(before + 1));
    await waitFor(() => expect(screen.queryByTestId("budget-form")).not.toBeInTheDocument());
  });

  it("deactivates with a reason (soft delete)", async () => {
    const { calls, bodies } = stubFetch({ ...base, "/api/cost/budgets/b-sql": { budget_id: "b-sql", active: false } });
    renderWithApp(<Budgets />, { route: "/cost/budgets", path: "/cost/budgets" });
    const rows = await screen.findAllByTestId("budget-row");
    fireEvent.click(within(rows[2]).getByTestId("budget-deactivate"));
    fireEvent.change(screen.getByTestId("budget-deactivate-modal-reason"), { target: { value: "project ended" } });
    fireEvent.click(screen.getByTestId("budget-deactivate-modal-confirm"));
    expect(await screen.findByTestId("budget-notice")).toHaveTextContent("deactivated");
    expect(bodies[calls.indexOf("DELETE /api/cost/budgets/b-sql")]).toEqual({ reason: "project ended" });
  });

  it("viewers cannot create, edit or deactivate", async () => {
    stubFetch({ ...base, ...viewer });
    renderWithApp(<Budgets />, { route: "/cost/budgets", path: "/cost/budgets" });
    await screen.findAllByTestId("budget-row");
    await waitFor(() => expect(screen.getByTestId("budget-new")).toBeDisabled());
    expect(screen.getAllByTestId("budget-edit")[0]).toBeDisabled();
    expect(screen.getAllByTestId("budget-deactivate")[0]).toBeDisabled();
  });

  it("empty + error states", async () => {
    stubFetch({ ...base, "/api/cost/budgets": env({ items: [] }) });
    const { unmount } = renderWithApp(<Budgets />, { route: "/cost/budgets", path: "/cost/budgets" });
    expect(await screen.findByText("No budgets yet")).toBeInTheDocument();
    unmount();
    stubFetch({ ...admin, "/api/cost/budgets": { __reject: true } });
    renderWithApp(<Budgets />, { route: "/cost/budgets", path: "/cost/budgets" });
    expect(await screen.findByTestId("error-state")).toBeInTheDocument();
  });

  it("says when the app store is unreachable instead of showing an empty list as real", async () => {
    stubFetch({ ...base, "/api/cost/budgets": env({ items: [], total: 0, store: { ok: false, error: "Lakebase unavailable" } }) });
    renderWithApp(<Budgets />, { route: "/cost/budgets", path: "/cost/budgets" });
    expect(await screen.findByTestId("store-notice")).toHaveTextContent("Budgets: not available — the app store (Lakebase) is unreachable.");
    expect(screen.getByText("Budgets cannot be read right now")).toBeInTheDocument();
    expect(screen.queryByText("No budgets yet")).not.toBeInTheDocument();
    expect(screen.getByTestId("budget-new")).toBeDisabled();
  });

  it("validation helpers", () => {
    expect(parseThresholds("100, 50 80%")).toEqual([50, 80, 100]);
    expect(parseThresholds("0")).toBeNull();
    expect(parseThresholds("")).toBeNull();
    expect(validateBudget({ name: "x", scope_type: "tag", scope_value: "nokey", amount: "10", thresholds: "80", owner_email: "" })).toHaveProperty("scope_value");
    expect(validateBudget({ name: "x", scope_type: "account", scope_value: "", amount: "10", thresholds: "80", owner_email: "a@example.com" })).toEqual({});
  });
});
