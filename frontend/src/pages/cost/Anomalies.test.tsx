import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Anomalies from "./Anomalies";
import { anomalies, explore, hourly, provisioning } from "./lib/testFixtures";

const me = { "/api/me": meFixture() };
const base = {
  ...me,
  "/api/cost/anomalies": env({ items: anomalies, total: anomalies.length }),
  "/api/cost/hourly": env({ items: hourly }),
  "/api/cost/provisioning": env({ items: provisioning }),
  "/api/cost/explore": env(explore("product")),
};

describe("Anomalies", () => {
  it("renders anomaly cards ranked by severity with drivers, billed labels and explorer deep links", async () => {
    stubFetch(base);
    renderWithApp(<Anomalies />, { route: "/cost/anomalies", path: "/cost/anomalies" });
    const cards = await screen.findAllByTestId("anomaly-card");
    expect(cards).toHaveLength(2);
    expect(cards[0]).toHaveTextContent("Serving endpoint claims-triage-llm");
    expect(within(cards[0]).getByTestId("severity-badge")).toHaveAttribute("data-severity", "critical");
    expect(within(cards[0]).getAllByTestId("basis-badge")[0]).toHaveAttribute("data-basis", "billed");
    expect(within(cards[0]).getByTestId("anomaly-drivers")).toHaveTextContent("+$1,310");
    const link = within(cards[0]).getByTestId("investigate-link").getAttribute("href")!;
    const q = new URL(link, "http://x").searchParams;
    expect(q.get("resource")).toBe("ep-claims-triage");
    expect(q.get("from")).toBe("2026-11-14");
    expect(q.get("group_by")).toBe("sku");
    expect(within(cards[0]).getByTestId("governed-action")).toHaveAttribute("data-action", "submit_for_review");
    expect(within(cards[1]).getByTestId("identity-link")).toHaveAttribute("href", "/security/access?principal=USER%3Agrace.kim%40example.com");
    expect(within(screen.getByTestId("kpi-excess")).getByTestId("basis-badge")).toHaveAttribute("data-basis", "estimate");
    expect(within(cards[0]).getAllByTestId("basis-badge")[1]).toHaveAttribute("data-basis", "estimate"); // expected cost
  });

  it("fetches each anomaly's daily series around its date", async () => {
    const { calls } = stubFetch(base);
    renderWithApp(<Anomalies />, { route: "/cost/anomalies", path: "/cost/anomalies" });
    await screen.findAllByTestId("anomaly-card");
    await waitFor(() => expect(calls.some((c) => c.includes("/api/cost/explore") && c.includes("resource=ep-claims-triage") && c.includes("from=2026-11-14"))).toBe(true));
  });

  it("filters by severity chip client-side", async () => {
    stubFetch(base);
    renderWithApp(<Anomalies />, { route: "/cost/anomalies", path: "/cost/anomalies" });
    await screen.findAllByTestId("anomaly-card");
    fireEvent.click(screen.getByRole("button", { name: /critical/i, pressed: true }));
    await waitFor(() => expect(screen.getAllByTestId("anomaly-card")).toHaveLength(1));
  });

  it("shows hourly spend and unusual provisioning with estimate-labelled hourly cost", async () => {
    const { calls } = stubFetch(base);
    renderWithApp(<Anomalies />, { route: "/cost/anomalies", path: "/cost/anomalies" });
    expect(await screen.findByTestId("hourly-chart")).toBeInTheDocument();
    expect(within(screen.getByTestId("kpi-last24")).getByTestId("kpi-value")).toHaveTextContent("$");
    const table = await screen.findByTestId("provisioning-table");
    expect(within(table).getByText("gpu-burst-x8")).toBeInTheDocument();
    expect(within(table.querySelector("thead")!).getByTestId("basis-badge")).toHaveAttribute("data-basis", "estimate");
    expect(calls).toContain("GET /api/cost/provisioning?unusual=true");
    fireEvent.click(screen.getByTestId("unusual-toggle"));
    await waitFor(() => expect(calls).toContain("GET /api/cost/provisioning"));
  });

  it("empty: says billed cost stayed within its normal range", async () => {
    stubFetch({ ...base, "/api/cost/anomalies": env({ items: [] }), "/api/cost/provisioning": env({ items: [] }), "/api/cost/hourly": env({ items: [] }) });
    renderWithApp(<Anomalies />, { route: "/cost/anomalies", path: "/cost/anomalies" });
    expect(await screen.findByText("No spend anomalies in the window")).toBeInTheDocument();
    expect(screen.getByText("No hourly cost yet")).toBeInTheDocument();
    expect(screen.getByText("No unusual provisioning")).toBeInTheDocument();
  });

  it("error: each panel degrades on its own", async () => {
    stubFetch({ ...me, "/api/cost/anomalies": { __reject: true } });
    renderWithApp(<Anomalies />, { route: "/cost/anomalies", path: "/cost/anomalies" });
    expect(await screen.findByTestId("error-state")).toHaveTextContent("unreachable");
    expect(await screen.findAllByTestId("api-unavailable")).toHaveLength(2); // hourly + provisioning are 404
  });
});
