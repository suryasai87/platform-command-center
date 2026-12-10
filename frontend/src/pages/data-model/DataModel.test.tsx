import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import fixture from "../../modules/datamodel/__fixtures__/data-model.json";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import DataModel from "./DataModel";

const SLOW = { timeout: 15000 };

describe("Data Model page", () => {
  it("renders the tiles, the ER explorer at the Architecture level and the table catalogue", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/data-model": env(fixture) });
    renderWithApp(<DataModel />);
    const tiles = await screen.findByTestId("data-model-tiles");
    expect(tiles).toHaveTextContent("UC gold tables34");
    expect(tiles).toHaveTextContent("Lakebase serving30");
    expect(tiles).toHaveTextContent("App store tables27");
    expect(tiles).toHaveTextContent("Logical foreign keys43");
    await waitFor(() => expect(screen.getByTestId("erd-canvas")).toHaveAttribute("data-level", "architecture"), SLOW);
    expect(screen.getByTestId("erd-arch-system_tables")).toBeInTheDocument();
    expect(screen.getByTestId("erd-export-svg")).toBeInTheDocument();
    expect(screen.getByTestId("erd-export-png")).toBeInTheDocument();
    expect(screen.getAllByTestId("source-pill")[0]).toHaveAttribute("data-source", "lakebase");
    expect(screen.queryByTestId("erd-derived")).not.toBeInTheDocument();

    const catalogue = screen.getByTestId("table-catalogue");
    fireEvent.change(within(catalogue).getByPlaceholderText("Filter tables, layers, domains…"), { target: { value: "remediation_request" } });
    fireEvent.click(within(catalogue).getByText("pcc.remediation_request"));
    const drawer = await screen.findByTestId("table-columns-drawer");
    expect(within(drawer).getByRole("table", { name: "Columns of remediation_request" })).toHaveTextContent("plan_hash");
  }, 30000);

  it("a partial payload still draws and says what the browser derived", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/data-model": env({ tables: [
      { table: "platform_cc.principals", columns: [{ name: "principal_key", type: "STRING" }] },
      { name: "alert", schema: "pcc", store: "lakebase", columns: [{ name: "alert_id", type: "text" }, { name: "request_id", type: "text" }] },
    ] }, "synthetic", "lakebase unreachable") });
    renderWithApp(<DataModel />);
    await waitFor(() => expect(screen.getByTestId("erd-canvas")).toHaveAttribute("data-level", "architecture"), SLOW);
    expect(screen.getByTestId("erd-derived")).toHaveTextContent("domains (from the data contract)");
    expect(screen.getByTestId("data-model-tiles")).toHaveTextContent("derived from the data contract");
    expect(screen.getAllByTestId("source-pill")[0]).toHaveAttribute("data-source", "synthetic");
  }, 30000);

  it("a missing endpoint shows a retryable error, never a blank page", async () => {
    stubFetch({ "/api/me": meFixture() });
    renderWithApp(<DataModel />);
    const err = await screen.findByTestId("error-state");
    expect(err).toHaveTextContent("GET /api/data-model) is not deployed yet");
    expect(within(err).getByRole("button", { name: /Retry/ })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1, name: "Data Model" })).toBeInTheDocument();
  });

  it("an empty payload says there are no tables yet", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/data-model": env({ schemas: [], lakebase: { schemas: [] } }) });
    renderWithApp(<DataModel />);
    expect(await screen.findByTestId("empty-state")).toHaveTextContent("No tables in the data model yet");
  });
});
