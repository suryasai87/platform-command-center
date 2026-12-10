import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import CostOverview from "./CostOverview";
import { costOverview, resourceDetail } from "./lib/testFixtures";

const me = { "/api/me": meFixture() };

describe("Cost overview", () => {
  it("renders the KPIs with a basis badge on every money number", async () => {
    stubFetch({ ...me, "/api/cost/overview": env(costOverview) });
    renderWithApp(<CostOverview />);
    const mtd = await screen.findByTestId("kpi-mtd");
    expect(within(mtd).getByTestId("kpi-value")).toHaveTextContent("$12,451");
    expect(within(mtd).getByTestId("basis-badge")).toHaveAttribute("data-basis", "billed");
    expect(within(mtd).getByTestId("kpi-delta")).toHaveTextContent("+11.2%");
    expect(within(screen.getByTestId("kpi-list")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "list");
    expect(within(screen.getByTestId("kpi-list"))).toBeTruthy();
    expect(screen.getByTestId("kpi-list")).toHaveTextContent("discount $2,733 (18.0%)");
    expect(within(screen.getByTestId("kpi-projected")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "estimate");
    expect(within(screen.getByTestId("kpi-savings")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "estimate");
    expect(within(screen.getByTestId("kpi-prev")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "billed");
    expect(screen.getByTestId("source-pill")).toHaveAttribute("data-source", "lakebase");
  });

  it("says cloud infrastructure cost is not available and names the integration", async () => {
    stubFetch({ ...me, "/api/cost/overview": env(costOverview) });
    renderWithApp(<CostOverview />);
    const na = await screen.findByTestId("not-available");
    expect(na).toHaveTextContent("Cloud infrastructure (VM, storage, network): not available — integration required: AWS CUR / Azure Cost Management export");
  });

  it("shows the estimate method in the basis tooltip", async () => {
    stubFetch({ ...me, "/api/cost/overview": env(costOverview) });
    renderWithApp(<CostOverview />);
    const badge = within(await screen.findByTestId("kpi-projected")).getByTestId("basis-badge");
    fireEvent.mouseEnter(badge.parentElement!);
    expect(await screen.findByTestId("basis-method")).toHaveTextContent("dow-seasonal linear trend, 56-day fit");
  });

  it("lists top products / workspaces / identities with drill links and an access link for identities", async () => {
    stubFetch({ ...me, "/api/cost/overview": env(costOverview) });
    renderWithApp(<CostOverview />);
    const products = await screen.findByTestId("by-product");
    expect(within(products).getAllByRole("link")[0]).toHaveAttribute("href", "/cost/explorer?group_by=resource&product=SQL");
    const ids = screen.getByTestId("top-identities");
    const access = within(ids).getAllByTestId("identity-link");
    expect(access[0]).toHaveAttribute("href", "/security/access?principal=USER%3Aliam.okafor%40example.com");
    expect(access[1]).toHaveAttribute("href", "/security/access?principal=SP%3A0a1b2c3d-1111-2222-3333-444455556666");
  });

  it("opens the resource drawer from a top resource", async () => {
    const { calls } = stubFetch({ ...me, "/api/cost/overview": env(costOverview), "/api/cost/resources/": env(resourceDetail) });
    renderWithApp(<CostOverview />);
    fireEvent.click(within(await screen.findByTestId("top-resources")).getByRole("button", { name: /nwh-bi-warehouse/ }));
    expect(await screen.findByTestId("resource-detail")).toBeInTheDocument();
    expect(calls).toContain("GET /api/cost/resources/SQL_WAREHOUSE/a1b2c3d4e5f60001");
    expect(screen.getByTestId("resource-drawer")).toHaveTextContent("Medium");
  });

  it("re-reads with the chosen window", async () => {
    const { calls } = stubFetch({ ...me, "/api/cost/overview": env(costOverview) });
    renderWithApp(<CostOverview />);
    await screen.findByTestId("kpi-mtd");
    fireEvent.click(screen.getByRole("radio", { name: "90 d" }));
    await waitFor(() => expect(calls).toContain("GET /api/cost/overview?days=90"));
  });

  it("renders empty sections when the estate has no cost yet", async () => {
    stubFetch({ ...me, "/api/cost/overview": env({ ...costOverview, trend_30d: [], by_product: [], by_workspace: [], top_resources: [], top_identities: [], top_recs: [], budgets: null }) });
    renderWithApp(<CostOverview />);
    expect(await screen.findByText("No daily cost yet")).toBeInTheDocument();
    expect(screen.getByText("No open recommendations")).toBeInTheDocument();
    expect(screen.getByText("No budgets yet")).toBeInTheDocument();
  });

  it("explains a missing endpoint (404) instead of going blank", async () => {
    stubFetch(me);
    renderWithApp(<CostOverview />);
    expect(await screen.findByTestId("api-unavailable")).toHaveTextContent("/api/cost/overview");
    expect(screen.getByTestId("not-available")).toBeInTheDocument();
  });

  it("shows an error with retry when the backend is unreachable", async () => {
    stubFetch({ ...me, "/api/cost/overview": { __reject: true } });
    renderWithApp(<CostOverview />);
    const err = await screen.findByTestId("error-state");
    expect(err).toHaveTextContent("unreachable");
    expect(within(err).getByRole("button", { name: /retry/i })).toBeInTheDocument();
  });
});
