import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Chargeback from "./Chargeback";
import { chargeback, labor } from "./lib/testFixtures";

const me = { "/api/me": meFixture() };
const cbRoute = (url: string) => env(chargeback(new URL(url, "http://x").searchParams.get("allocation") === "proportional" ? "proportional" : "direct"));

describe("Chargeback", () => {
  it("direct mode: billed direct cost, unattributed shown separately, no allocated column", async () => {
    const { calls } = stubFetch({ ...me, "/api/cost/chargeback": cbRoute });
    renderWithApp(<Chargeback />);
    const tab = await screen.findByTestId("chargeback-tab");
    expect(tab).toHaveAttribute("data-allocation", "direct");
    expect(calls.some((c) => c.startsWith("GET /api/cost/chargeback?dimension=business_unit&month=") && c.endsWith("allocation=direct"))).toBe(true);
    const thead = screen.getByTestId("chargeback-table").querySelector("thead")!;
    expect(within(thead).getAllByTestId("basis-badge").map((b) => b.getAttribute("data-basis"))).toEqual(["billed", "billed"]);
    expect(within(screen.getByTestId("kpi-unattributed")).getByTestId("kpi-value")).toHaveTextContent("$2,240");
    expect(within(screen.getByTestId("kpi-direct")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "billed");
  });

  it("toggling to proportional refetches and labels the allocated column with its rule", async () => {
    const { calls } = stubFetch({ ...me, "/api/cost/chargeback": cbRoute });
    renderWithApp(<Chargeback />);
    await screen.findByTestId("chargeback-tab");
    fireEvent.click(screen.getByRole("radio", { name: "Proportional" }));
    await waitFor(() => expect(screen.getByTestId("chargeback-tab")).toHaveAttribute("data-allocation", "proportional"));
    expect(calls.some((c) => c.endsWith("allocation=proportional"))).toBe(true);
    const thead = screen.getByTestId("chargeback-table").querySelector("thead")!;
    expect(thead).toHaveTextContent("Shared");
    const allocated = within(thead).getAllByTestId("basis-badge").filter((b) => b.getAttribute("data-basis") === "allocated");
    expect(allocated.length).toBe(2);
    fireEvent.mouseEnter(allocated[0].parentElement!);
    expect(await screen.findByTestId("basis-rule")).toHaveTextContent("spread by each unit's share of direct billed cost");
    expect(screen.getByTestId("allocation-rule")).toHaveTextContent("Proportional allocation");
    expect(within(screen.getByTestId("kpi-allocated")).getByTestId("kpi-value")).toHaveTextContent("$1,560");
  });

  it("changes dimension and month", async () => {
    const { calls } = stubFetch({ ...me, "/api/cost/chargeback": cbRoute });
    renderWithApp(<Chargeback />);
    await screen.findByTestId("chargeback-tab");
    fireEvent.change(screen.getByTestId("dimension-select"), { target: { value: "identity" } });
    await waitFor(() => expect(calls.some((c) => c.includes("dimension=identity"))).toBe(true));
    const month = (screen.getByTestId("month-select") as HTMLSelectElement).options[1].value;
    fireEvent.change(screen.getByTestId("month-select"), { target: { value: month } });
    await waitFor(() => expect(calls.some((c) => c.includes(`month=${month}`) && c.includes("dimension=identity"))).toBe(true));
  });

  it("exports through the logged server endpoint, and says so when it has to fall back", async () => {
    const { calls } = stubFetch({ ...me, "/api/cost/chargeback": cbRoute, "/api/cost/chargeback/export": "key,total\r\nA,1\r\n" });
    const { unmount } = renderWithApp(<Chargeback />);
    await screen.findByTestId("chargeback-tab");
    fireEvent.click(screen.getByTestId("chargeback-export"));
    expect(await screen.findByTestId("export-note")).toHaveTextContent("recorded in the export log");
    expect(calls.some((c) => c.startsWith("GET /api/cost/chargeback/export?format=csv&dimension=business_unit"))).toBe(true);
    unmount();
    stubFetch({ ...me, "/api/cost/chargeback": cbRoute, "/api/cost/chargeback/export": { __status: 404, __body: { detail: "not found", code: "not_found" } } });
    renderWithApp(<Chargeback />);
    await screen.findByTestId("chargeback-tab");
    fireEvent.click(screen.getByTestId("chargeback-export"));
    expect(await screen.findByTestId("export-note")).toHaveTextContent("NOT recorded in the export log");
  });

  it("labour tab: estimate with method, support effort not available", async () => {
    const { calls } = stubFetch({ ...me, "/api/cost/chargeback": cbRoute, "/api/cost/labor": env(labor) });
    renderWithApp(<Chargeback />);
    await screen.findByTestId("chargeback-tab");
    fireEvent.click(screen.getByTestId("tab-labour"));
    const tab = await screen.findByTestId("labour-tab");
    expect(calls.some((c) => c.startsWith("GET /api/cost/labor?month="))).toBe(true);
    expect(within(screen.getByTestId("kpi-labour")).getByTestId("kpi-value")).toHaveTextContent("$9,120");
    expect(within(screen.getByTestId("kpi-labour")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "estimate");
    expect(within(tab).getByTestId("not-available")).toHaveTextContent("Support / ticket effort: not available — integration required: ITSM (ServiceNow / Jira)");
  });

  it("proportional mode reports the unattributed cost that was spread", async () => {
    stubFetch({ ...me, "/api/cost/chargeback": env({ ...chargeback("proportional"), unattributed_billed: 0, unattributed_before_allocation: 1560 }) });
    renderWithApp(<Chargeback />);
    await screen.findByTestId("chargeback-tab");
    expect(within(screen.getByTestId("kpi-unattributed")).getByTestId("kpi-value")).toHaveTextContent("$1,560");
  });

  it("labour without a rate card shows hours, no invented dollars", async () => {
    stubFetch({ ...me, "/api/cost/chargeback": cbRoute, "/api/cost/labor": env({ ...labor, total: 0, roles_without_rate: ["metastore_admin"],
      rows: [{ ...labor.rows[0] }, { ...labor.rows[1], rate: null, estimate: null }] }) });
    renderWithApp(<Chargeback />);
    await screen.findByTestId("chargeback-tab");
    fireEvent.click(screen.getByTestId("tab-labour"));
    expect(await screen.findByTestId("missing-rates")).toHaveTextContent("metastore admin");
    expect(screen.getByTestId("labour-table")).toHaveTextContent("no rate");
    expect(screen.getByTestId("kpi-labour")).toHaveTextContent("no rate card for metastore admin");
  });

  it("empty + error", async () => {
    stubFetch({ ...me, "/api/cost/chargeback": env({ rows: [], unattributed_billed: 0, method: "direct", month: "2026-12" }) });
    const { unmount } = renderWithApp(<Chargeback />);
    expect(await screen.findByText("Nothing to charge")).toBeInTheDocument();
    unmount();
    stubFetch({ ...me, "/api/cost/chargeback": { __reject: true } });
    renderWithApp(<Chargeback />);
    expect(await screen.findByTestId("error-state")).toBeInTheDocument();
  });
});
