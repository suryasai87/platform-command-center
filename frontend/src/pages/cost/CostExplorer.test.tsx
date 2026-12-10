import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import CostExplorer from "./CostExplorer";
import { readExplorerState, writeExplorerState } from "./lib/costLib";
import { explore, resourceDetail } from "./lib/testFixtures";

const me = { "/api/me": meFixture() };
const exploreRoute = (url: string) => env(explore(new URL(url, "http://x").searchParams.get("group_by") ?? "product"));
const exploreCalls = (calls: string[]) => calls.filter((c) => c.startsWith("GET /api/cost/explore")).map((c) => new URL(c.slice(4), "http://x").searchParams);

describe("Cost explorer", () => {
  it("renders the breakdown with basis-labelled money columns and the unattributed callout", async () => {
    stubFetch({ ...me, "/api/cost/explore": exploreRoute });
    renderWithApp(<CostExplorer />, { route: "/cost/explorer", path: "/cost/explorer" });
    const table = await screen.findByTestId("explorer-table");
    expect(within(table).getAllByTestId("data-row")).toHaveLength(2);
    const headerBadges = within(table.querySelector("thead")!).getAllByTestId("basis-badge").map((b) => b.getAttribute("data-basis"));
    expect(headerBadges).toEqual(expect.arrayContaining(["billed", "list"]));
    expect(within(screen.getByTestId("kpi-total")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "billed");
    expect(screen.getByTestId("unattributed-callout")).toHaveTextContent("18.0% of billed spend in scope ($2,240) has no product");
    expect(screen.getByTestId("explorer-chart")).toBeInTheDocument();
  });

  it("drills down: a row click adds a filter chip and refetches with that filter", async () => {
    const { calls } = stubFetch({ ...me, "/api/cost/explore": exploreRoute, "/api/cost/resources/": env(resourceDetail) });
    renderWithApp(<CostExplorer />, { route: "/cost/explorer", path: "/cost/explorer" });
    const rows = await screen.findAllByTestId("data-row");
    expect(screen.queryByTestId("filter-chip")).not.toBeInTheDocument();
    fireEvent.click(rows[0]);
    const chip = await screen.findByTestId("filter-chip");
    expect(chip).toHaveTextContent("Product: SQL");
    await waitFor(() => {
      const last = exploreCalls(calls).pop()!;
      expect(last.get("product")).toBe("SQL");
      expect(last.get("group_by")).toBe("resource");
    });
    // the next level is resources: a row click now opens the resource drawer instead of drilling
    await waitFor(() => expect(screen.getAllByTestId("data-row")[0]).toHaveTextContent("nwh-bi-warehouse"));
    fireEvent.click(screen.getAllByTestId("data-row")[0]);
    expect(await screen.findByTestId("resource-detail")).toBeInTheDocument();
    expect(calls).toContain("GET /api/cost/resources/SQL_WAREHOUSE/a1b2c3d4e5f60001");
    // "Filter explorer to this resource" adds the second crumb and groups by identity
    fireEvent.click(screen.getByTestId("drawer-drill"));
    await waitFor(() => expect(screen.getAllByTestId("filter-chip")).toHaveLength(2));
    expect(screen.getAllByTestId("filter-chip")[1]).toHaveTextContent("Resource: nwh-bi-warehouse");
    await waitFor(() => {
      const last = exploreCalls(calls).pop()!;
      expect(last.get("resource")).toBe("a1b2c3d4e5f60001");
      expect(last.get("product")).toBe("SQL");
      expect(last.get("group_by")).toBe("identity");
    });
  });

  it("removing a chip refetches without it", async () => {
    const { calls } = stubFetch({ ...me, "/api/cost/explore": exploreRoute });
    renderWithApp(<CostExplorer />, { route: "/cost/explorer?group_by=resource&product=SQL", path: "/cost/explorer" });
    expect(await screen.findByTestId("filter-chip")).toHaveTextContent("Product: SQL");
    fireEvent.click(screen.getByRole("button", { name: "Remove filter Product: SQL" }));
    await waitFor(() => expect(screen.queryByTestId("filter-chip")).not.toBeInTheDocument());
    await waitFor(() => expect(exploreCalls(calls).pop()!.get("product")).toBeNull());
  });

  it("switches basis to list and regroups via the dimension picker", async () => {
    const { calls } = stubFetch({ ...me, "/api/cost/explore": exploreRoute });
    renderWithApp(<CostExplorer />, { route: "/cost/explorer", path: "/cost/explorer" });
    await screen.findByTestId("explorer-table");
    fireEvent.click(screen.getByRole("radio", { name: "List" }));
    await waitFor(() => expect(exploreCalls(calls).pop()!.get("basis")).toBe("list"));
    expect(within(screen.getByTestId("kpi-total")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "list");
    fireEvent.change(screen.getByTestId("group-by"), { target: { value: "team" } });
    await waitFor(() => expect(exploreCalls(calls).pop()!.get("group_by")).toBe("team"));
  });

  it("round-trips state through the URL", () => {
    const s = readExplorerState(new URLSearchParams("group_by=identity&product=SQL&warehouse=wh1&warehouse_label=BI&range=custom&from=2026-11-01&to=2026-11-30&grain=week&basis=list"));
    expect(s.crumbs).toEqual([{ dim: "product", key: "SQL", label: "SQL" }, { dim: "warehouse", key: "wh1", label: "BI" }]);
    expect(s).toMatchObject({ group_by: "identity", from: "2026-11-01", to: "2026-11-30", grain: "week", basis: "list" });
    expect(readExplorerState(writeExplorerState(s))).toEqual(s);
  });

  it("shows an empty state when nothing is billed in scope", async () => {
    stubFetch({ ...me, "/api/cost/explore": env({ group_by: "product", rows: [], series: [], total: { billed_cost: 0, list_cost: 0 }, unattributed: { billed_cost: 0, share_pct: 0 } }) });
    renderWithApp(<CostExplorer />, { route: "/cost/explorer", path: "/cost/explorer" });
    expect(await screen.findByText("No spend in this scope")).toBeInTheDocument();
  });

  it("explains a missing explorer API", async () => {
    stubFetch(me);
    renderWithApp(<CostExplorer />, { route: "/cost/explorer", path: "/cost/explorer" });
    expect(await screen.findByTestId("api-unavailable")).toHaveTextContent("/api/cost/explore");
    expect(screen.getByTestId("explorer-controls")).toBeInTheDocument();
  });
});
