import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import fixture from "./__fixtures__/data-model.json";
import { mockRaster } from "./__fixtures__/raster";
import { toErModel } from "./adapter";
import { ErExplorer } from "./ErExplorer";

const model = toErModel(fixture);
const SLOW = { timeout: 15000 };

async function canvasAt(level: string) {
  await waitFor(() => expect(screen.getByTestId("erd-canvas")).toHaveAttribute("data-level", level), SLOW);
  return screen.getByTestId("erd-canvas");
}

function setup(m = model) {
  render(<ErExplorer model={m} filePrefix="platform-command-center-data-model" sourceSlot={<span data-testid="src">Lakebase</span>} />);
  return userEvent.setup();
}

describe("ErExplorer — zoom levels", () => {
  it("switches between the four levels with the segmented control", async () => {
    const user = setup();
    let c = await canvasAt("architecture");
    expect(c).toHaveAttribute("data-arch", String(model.architecture.nodes.length));
    expect(screen.getByTestId("erd-arch-system_tables")).toHaveTextContent("System tables");
    expect(screen.getByTestId("erd-arch-scim_permissions")).toHaveTextContent("write-back: approval-gated");
    expect(screen.getByTestId("src")).toBeInTheDocument();
    expect(screen.getByTestId("erd-zoom-out")).toBeDisabled();

    await user.click(screen.getByRole("radio", { name: "Domains" }));
    c = await canvasAt("domain");
    expect(c).toHaveAttribute("data-domains", "11");
    expect(screen.getByTestId("erd-domain-remediation")).toHaveTextContent("Remediation workflow");
    for (const l of ["gold", "serving", "app", "sandbox"]) expect(screen.getByTestId(`erd-lane-${l}`)).toBeInTheDocument();
    expect(screen.getAllByTestId("erd-logo-lakebase").length).toBeGreaterThan(0);
    expect(screen.getByTestId("erd-ext-system_tables")).toBeInTheDocument();

    await user.click(screen.getByRole("radio", { name: "Entities" }));
    c = await canvasAt("entity");
    expect(c).toHaveAttribute("data-tables", "94");
    expect(screen.getByTestId("erd-table-pcc.remediation_request")).toHaveTextContent("Remediation requests");
    expect(screen.getByTestId("erd-table-pcc.remediation_request")).not.toHaveTextContent("plan_hash");

    await user.click(screen.getByRole("radio", { name: "Columns" }));
    c = await canvasAt("column");
    expect(within(screen.getByTestId("erd-table-pcc.remediation_request")).getByText("plan_hash")).toBeInTheDocument();
    expect(screen.getByTestId("erd-edges")).toHaveAttribute("data-count", c.getAttribute("data-edges"));
    expect(screen.getByTestId("erd-legend")).toHaveTextContent("Logical foreign key");
  }, 30000);

  it("clicking zooms in (layer → domains → entities → columns) and the breadcrumb / Zoom out go back up", async () => {
    setup();
    await canvasAt("architecture");
    fireEvent.click(screen.getByTestId("erd-arch-app_store"));
    await canvasAt("domain");
    expect(screen.getByTestId("erd")).toHaveAttribute("data-focus", "app");
    expect(screen.getByTestId("erd-breadcrumb")).toHaveTextContent("ArchitectureDomainsLakebase app store layer");

    fireEvent.click(screen.getByTestId("erd-domain-remediation"));
    await canvasAt("entity");
    expect(screen.getByTestId("erd")).toHaveAttribute("data-focus", "remediation");
    expect(screen.getByTestId("erd-breadcrumb")).toHaveTextContent("Remediation workflow");
    expect(screen.getByTestId("erd-focus-summary")).toHaveTextContent("one-use signed token");

    fireEvent.click(screen.getByTestId("erd-table-pcc.approval"));
    await canvasAt("column");
    expect(screen.getByTestId("erd")).toHaveAttribute("data-focus", "remediation › pcc.approval");
    expect(screen.getByTestId("erd-breadcrumb")).toHaveTextContent("Approvals");

    fireEvent.click(within(screen.getByTestId("erd-breadcrumb")).getByRole("button", { name: "Remediation workflow" }));
    await canvasAt("entity");
    expect(screen.getByTestId("erd")).toHaveAttribute("data-focus", "remediation");
    fireEvent.click(screen.getByTestId("erd-zoom-out"));
    await canvasAt("domain");
    expect(screen.getByTestId("erd")).toHaveAttribute("data-focus", "remediation");
    fireEvent.click(within(screen.getByTestId("erd-breadcrumb")).getByRole("button", { name: "Domains" }));
    await waitFor(() => expect(screen.getByTestId("erd")).toHaveAttribute("data-focus", ""));
    fireEvent.click(screen.getByTestId("erd-zoom-out"));
    await canvasAt("architecture");
    fireEvent.click(screen.getByTestId("erd-fit"));
    expect(screen.getByTestId("erd-zoom-out")).toBeDisabled();
  }, 30000);

  it("a table at the Columns level opens the drawer with columns, types, keys, comments and relationships", async () => {
    setup();
    await canvasAt("architecture");
    fireEvent.click(screen.getByRole("radio", { name: "Columns" }));
    await canvasAt("column");
    fireEvent.click(screen.getByTestId("erd-table-pcc.approval"));
    const dialog = await screen.findByTestId("erd-table-drawer");
    const cols = within(dialog).getByRole("table", { name: "Columns of approval" });
    expect(cols).toHaveTextContent("break_glass");
    expect(cols).toHaveTextContent("boolean");
    expect(cols).toHaveTextContent("FK → pcc.remediation_request.request_id");
    expect(dialog).toHaveTextContent("approval_id (declared)");
    expect(within(dialog).getByTestId("erd-drawer-relationships")).toHaveTextContent("approves");
    fireEvent.click(within(dialog).getByRole("button", { name: "remediation_request.request_id" }));
    expect(await screen.findByRole("table", { name: "Columns of remediation_request" })).toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape" });
    await waitFor(() => expect(screen.queryByTestId("erd-table-drawer")).not.toBeInTheDocument());
  }, 30000);

  it("an outside source opens its details (role, who reads it, write-back)", async () => {
    setup();
    await canvasAt("architecture");
    fireEvent.click(screen.getByTestId("erd-arch-system_tables"));
    const dialog = await screen.findByTestId("erd-arch-drawer");
    expect(dialog).toHaveTextContent("billing, audit, access, compute");
    expect(dialog).toHaveTextContent("Write-back");
    expect(dialog).toHaveTextContent("platform_cc.cost_daily");
    expect(await canvasAt("architecture")).toBeInTheDocument();
  });

  it("a partial payload renders every level and says what was derived", async () => {
    const partial = toErModel({ tables: [
      { table: "platform_cc.principals", columns: [{ name: "principal_key", type: "STRING" }] },
      { table: "platform_cc.uc_grants", columns: [{ name: "grant_key", type: "STRING" }, { name: "principal_key", type: "STRING" }] },
      { name: "alert", schema: "pcc", store: "lakebase", columns: [{ name: "alert_id", type: "text" }] },
    ] });
    const user = setup(partial);
    await canvasAt("architecture");
    expect(screen.getByTestId("erd-derived")).toHaveTextContent("domains (from the data contract)");
    expect(screen.getByTestId("erd-derived")).toHaveTextContent("architecture (from the data contract)");
    for (const l of ["Domains", "Entities", "Columns"]) {
      await user.click(screen.getByRole("radio", { name: l }));
      await waitFor(() => expect(screen.getByTestId("erd-canvas")).not.toHaveAttribute("data-level", "architecture"), SLOW);
    }
    expect(screen.queryByTestId("erd-error")).not.toBeInTheDocument();
  }, 30000);
});

describe("ErExplorer — export", () => {
  it("Export SVG and Download PNG save the current level", async () => {
    mockRaster();
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
    const saved: { name: string; blob: Blob }[] = [];
    let last: Blob | null = null;
    Object.assign(URL, { createObjectURL: vi.fn((b: Blob) => { last = b; return "blob:x"; }), revokeObjectURL: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) { saved.push({ name: this.download, blob: last! }); });
    const user = setup();
    await canvasAt("architecture");
    await user.click(screen.getByRole("radio", { name: "Entities" }));
    await canvasAt("entity");

    await user.click(screen.getByTestId("erd-export-svg"));
    await waitFor(() => expect(screen.getByTestId("erd-export-status")).toHaveTextContent("Downloaded platform-command-center-data-model-entities.svg"), SLOW);
    const svg = await saved[0].blob.text();
    expect(saved[0].name).toBe("platform-command-center-data-model-entities.svg");
    for (const t of ["principals", "remediation_request", "audit_log", "patients_pii_demo"]) expect(svg).toContain(t);

    await user.click(screen.getByTestId("erd-export-png"));
    await waitFor(() => expect(screen.getByTestId("erd-export-status")).toHaveTextContent("Downloaded platform-command-center-data-model-entities.png"), SLOW);
    expect(saved[1].name).toBe("platform-command-center-data-model-entities.png");
    expect(saved[1].blob.type).toBe("image/png");
  }, 30000);

  it("a failing export says so and the explorer keeps working", async () => {
    vi.stubGlobal("Image", class { onerror: (() => void) | null = null; set src(_v: string) { setTimeout(() => this.onerror?.(), 0); } });
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
    Object.assign(URL, { createObjectURL: vi.fn(() => "blob:x"), revokeObjectURL: vi.fn() });
    const user = setup();
    await canvasAt("architecture");
    await user.click(screen.getByTestId("erd-export-png"));
    await waitFor(() => expect(screen.getByTestId("erd-export-status")).toHaveTextContent("Export failed: The SVG could not be rasterised"), SLOW);
    expect(screen.getByTestId("erd-export-png")).not.toBeDisabled();
  });
});
