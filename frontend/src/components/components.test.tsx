import { act, fireEvent, render, screen, within } from "@testing-library/react";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { ApiError } from "../lib/api";
import { BarChart, BasisBadge, Card, ConfirmModal, DataTable, Drawer, EmptyState, ErrorBoundary, ErrorState, FlowDiagram,
  JsonView, KeyValue, KpiTile, Modal, NotAvailable, PageHeader, PermissionPath, SeverityBadge, Skeleton, SourcePill,
  Sparkline, StatusChip, Tabs, Timeline, TrendChart } from "./index";
import type { Column, ExportInfo } from "./index";

const inRouter = (ui: ReactElement) => render(<MemoryRouter>{ui}</MemoryRouter>);

describe("SourcePill", () => {
  it.each([["lakebase", "Lakebase"], ["warehouse", "Warehouse"], ["synthetic", "Synthetic"]] as const)("labels the %s tier", (source, label) => {
    render(<SourcePill source={source} as_of="2026-12-09T06:00:00Z" />);
    const pill = screen.getByTestId("source-pill");
    expect(pill).toHaveTextContent(label);
    expect(pill).toHaveAttribute("data-source", source);
    expect(pill.className).toContain({ lakebase: "text-success", warehouse: "text-info", synthetic: "text-warning" }[source]);
  });

  it("explains a degraded read on hover", () => {
    render(<SourcePill source="synthetic" degraded_reason="lakebase: timeout; warehouse: 403" />);
    fireEvent.mouseEnter(screen.getByTestId("source-pill").parentElement!);
    expect(screen.getByTestId("degraded-reason")).toHaveTextContent("Why degraded: lakebase: timeout; warehouse: 403");
    expect(screen.getByRole("tooltip")).toHaveTextContent("Not real telemetry");
  });

  it("renders nothing without a source", () => {
    const { container } = render(<SourcePill source={null} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe("BasisBadge", () => {
  it.each(["billed", "list", "estimate", "allocated"] as const)("labels %s", (basis) => {
    render(<BasisBadge basis={basis} />);
    expect(screen.getByTestId("basis-badge")).toHaveTextContent(basis);
    expect(screen.getByTestId("basis-badge")).toHaveAttribute("data-basis", basis);
  });

  it("shows the estimate method and allocation rule in the tooltip", () => {
    render(<><BasisBadge basis="estimate" method="idle hours × DBU rate" /><BasisBadge basis="allocated" rule="by tag_business_unit" /></>);
    const [est, alloc] = screen.getAllByTestId("basis-badge");
    fireEvent.mouseEnter(est.parentElement!);
    expect(screen.getByTestId("basis-method")).toHaveTextContent("Method: idle hours × DBU rate");
    expect(screen.getByRole("tooltip")).toHaveTextContent("computed by this app");
    fireEvent.mouseLeave(est.parentElement!);
    fireEvent.mouseEnter(alloc.parentElement!);
    expect(screen.getByTestId("basis-rule")).toHaveTextContent("Rule: by tag_business_unit");
  });
});

describe("SeverityBadge", () => {
  it.each(["critical", "high", "medium", "low"])("renders %s", (s) => {
    render(<SeverityBadge severity={s} count={3} />);
    expect(screen.getByTestId("severity-badge")).toHaveAttribute("data-severity", s);
    expect(screen.getByTestId("severity-badge")).toHaveTextContent(`${s}3`);
  });

  it("is case-insensitive and neutral for unknown values", () => {
    render(<><SeverityBadge severity="CRITICAL" /><SeverityBadge severity="weird" /></>);
    const [a, b] = screen.getAllByTestId("severity-badge");
    expect(a).toHaveAttribute("data-severity", "critical");
    expect(b).toHaveAttribute("data-severity", "unknown");
  });
});

// ------------------------------------------------------------------------------------------------ DataTable
interface Row { id: string; name: string; cost: number | null; sev: string; note?: string }
const rows: Row[] = [
  { id: "a", name: "alpha", cost: 30, sev: "high" },
  { id: "b", name: "bravo", cost: 10, sev: "low", note: 'has "quotes", commas' },
  { id: "c", name: "charlie", cost: null, sev: "high" },
  { id: "d", name: "delta", cost: 20, sev: "critical", note: "=SUM(A1)" },
  { id: "e", name: "echo", cost: 5, sev: "low" },
];
const cols: Column<Row>[] = [
  { key: "name", header: "Name" },
  { key: "cost", header: "Cost", format: "usd" },
  { key: "sev", header: "Severity", render: (r) => <SeverityBadge severity={r.sev} /> },
  { key: "note", header: "Note", hidden: true },
];
const names = () => screen.getAllByTestId("data-row").map((r) => r.querySelector("td")!.textContent);

describe("DataTable", () => {
  it("sorts desc → asc → off with nulls last", () => {
    render(<DataTable columns={cols} rows={rows} rowKey={(r) => r.id} />);
    fireEvent.click(screen.getByRole("button", { name: /Cost/ }));
    expect(names()).toEqual(["alpha", "delta", "bravo", "echo", "charlie"]);
    expect(screen.getByRole("columnheader", { name: /Cost/ })).toHaveAttribute("aria-sort", "descending");
    fireEvent.click(screen.getByRole("button", { name: /Cost/ }));
    expect(names()).toEqual(["echo", "bravo", "delta", "alpha", "charlie"]);
    fireEvent.click(screen.getByRole("button", { name: /Cost/ }));
    expect(names()).toEqual(["alpha", "bravo", "charlie", "delta", "echo"]);
  });

  it("filters across visible columns and says how many rows match", () => {
    render(<DataTable columns={cols} rows={rows} rowKey={(r) => r.id} />);
    expect(screen.getByTestId("table-count")).toHaveTextContent("5 rows");
    fireEvent.change(screen.getByTestId("table-filter"), { target: { value: "HIGH" } });
    expect(names()).toEqual(["alpha", "charlie"]);
    expect(screen.getByTestId("table-count")).toHaveTextContent("2 of 5 rows");
    fireEvent.change(screen.getByTestId("table-filter"), { target: { value: "quotes" } });   // hidden column is not searched
    expect(screen.getByText("No matching rows")).toBeInTheDocument();
  });

  it("exports the filtered rows as CSV with the visible columns, quoted and formula-safe", () => {
    const onExport = vi.fn<(i: ExportInfo<Row>) => void>();
    render(<DataTable columns={cols} rows={rows} rowKey={(r) => r.id} exportName="findings" onExport={onExport} initialSort={{ key: "name", dir: "asc" }} />);
    fireEvent.click(screen.getByTestId("table-columns"));
    fireEvent.click(within(screen.getByTestId("table-columns-menu")).getByLabelText("Note"));          // show Note
    fireEvent.click(within(screen.getByTestId("table-columns-menu")).getByLabelText("Severity"));      // hide Severity
    expect(screen.queryByRole("columnheader", { name: /Severity/ })).not.toBeInTheDocument();
    fireEvent.change(screen.getByTestId("table-filter"), { target: { value: "a" } });                  // alpha bravo charlie delta
    fireEvent.click(screen.getByTestId("table-export"));
    const info = onExport.mock.calls[0][0];
    expect(info.rows.map((r) => r.id)).toEqual(["a", "b", "c", "d"]);
    expect(info.filename).toMatch(/^findings-\d{4}-\d{2}-\d{2}\.csv$/);
    expect(info.csv.split("\r\n")).toEqual([
      "Name,Cost,Note", "alpha,30,", 'bravo,10,"has ""quotes"", commas"', "charlie,,", "delta,20,'=SUM(A1)", "",
    ]);
  });

  it("paginates and resets to the first page when filtering", () => {
    const many = Array.from({ length: 23 }, (_, i) => ({ id: `r${i}`, name: `row-${String(i).padStart(2, "0")}`, cost: i, sev: "low" }));
    render(<DataTable columns={cols} rows={many} rowKey={(r) => r.id} pageSize={10} />);
    expect(screen.getAllByTestId("data-row")).toHaveLength(10);
    expect(screen.getByTestId("table-range")).toHaveTextContent("1–10 of 23");
    fireEvent.click(screen.getByTestId("table-page-next"));
    expect(names()[0]).toBe("row-10");
    fireEvent.click(screen.getByTestId("table-page-next"));
    expect(screen.getAllByTestId("data-row")).toHaveLength(3);
    expect(screen.getByTestId("table-page-next")).toBeDisabled();
    fireEvent.change(screen.getByTestId("table-filter"), { target: { value: "row-1" } });   // back to page 1
    expect(names()).toEqual(Array.from({ length: 10 }, (_, i) => `row-1${i}`));
    expect(screen.queryByTestId("table-pager")).not.toBeInTheDocument();                   // fits on one page
  });

  it("row click + Enter, sticky header, empty state", () => {
    const onRow = vi.fn();
    const { rerender } = render(<DataTable columns={cols} rows={rows} rowKey={(r) => r.id} onRowClick={onRow} selectedKey="b" />);
    fireEvent.click(screen.getAllByTestId("data-row")[0]);
    fireEvent.keyDown(screen.getAllByTestId("data-row")[2], { key: "Enter" });
    expect(onRow.mock.calls.map((c) => c[0].id)).toEqual(["a", "c"]);
    expect(screen.getAllByTestId("data-row")[1]).toHaveAttribute("aria-selected", "true");
    expect(document.querySelector("thead")!.className).toContain("sticky");
    rerender(<DataTable columns={cols} rows={[]} rowKey={(r) => r.id} empty={<div>nothing here</div>} />);
    expect(screen.getByText("nothing here")).toBeInTheDocument();
    expect(screen.getByTestId("table-export")).toBeDisabled();
  });
});

// ------------------------------------------------------------------------------------------------ PermissionPath
describe("PermissionPath", () => {
  it("renders the steps as connected chips", () => {
    render(<PermissionPath path={JSON.stringify([{ kind: "principal", label: "ava@example.com" }, { kind: "group", label: "data-eng" },
      { kind: "grant", label: "ALL_PRIVILEGES on CATALOG main" }, { kind: "inherit", label: "SCHEMA main.finance" },
      { kind: "object", label: "TABLE main.finance.gl" }])} />);
    const steps = screen.getAllByTestId("path-step");
    expect(steps.map((s) => s.getAttribute("data-kind"))).toEqual(["principal", "group", "grant", "inherit", "object"]);
    expect(steps[2]).toHaveTextContent("ALL_PRIVILEGES on CATALOG main");
    expect(screen.getByLabelText("Permission path").querySelectorAll("svg.lucide-chevron-right")).toHaveLength(4);
  });

  it("accepts arrays, shows unknown kinds neutrally and falls back to text", () => {
    const { rerender } = render(<PermissionPath path={[{ kind: "admin", label: "workspace admins" }, { kind: "mystery", label: "x" }]} />);
    expect(screen.getAllByTestId("path-step")).toHaveLength(2);
    rerender(<PermissionPath path="direct grant (not JSON)" />);
    expect(screen.getByTestId("permission-path")).toHaveTextContent("direct grant (not JSON)");
    rerender(<PermissionPath path={null} />);
    expect(screen.getByTestId("permission-path")).toHaveTextContent("—");
  });
});

// ------------------------------------------------------------------------------------------------ ConfirmModal
describe("ConfirmModal", () => {
  it("enables confirm only after typing the word and giving a reason", async () => {
    const onConfirm = vi.fn(async () => {});
    render(<ConfirmModal open title="Revoke grant" message="This removes SELECT." typedConfirm="REVOKE" tone="danger"
      reason={{ minLength: 10 }} onCancel={() => {}} onConfirm={onConfirm} confirmLabel="Revoke" />);
    const confirm = screen.getByTestId("confirm-modal-confirm");
    expect(confirm).toBeDisabled();
    fireEvent.change(screen.getByTestId("confirm-modal-typed"), { target: { value: "revoke" } });
    fireEvent.change(screen.getByTestId("confirm-modal-reason"), { target: { value: "contractor offboarded" } });
    expect(confirm).toBeDisabled();                                  // case-sensitive
    fireEvent.change(screen.getByTestId("confirm-modal-typed"), { target: { value: "REVOKE" } });
    expect(confirm).toBeEnabled();
    await act(async () => { fireEvent.click(confirm); });
    expect(onConfirm).toHaveBeenCalledWith("contractor offboarded");
  });

  it("shows the server's error and stays open", async () => {
    const onConfirm = vi.fn(async () => { throw new ApiError(409, "request changed since the preview", "stale"); });
    render(<ConfirmModal open title="Execute" onCancel={() => {}} onConfirm={onConfirm} />);
    await act(async () => { fireEvent.click(screen.getByTestId("confirm-modal-confirm")); });
    expect(screen.getByTestId("confirm-modal-error")).toHaveTextContent("request changed since the preview");
    expect(screen.getByTestId("confirm-modal")).toBeInTheDocument();
  });

  it("cancel and Escape call onCancel", () => {
    const onCancel = vi.fn();
    render(<ConfirmModal open title="X" onCancel={onCancel} onConfirm={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledTimes(2);
  });
});

// ------------------------------------------------------------------------------------------------ the rest
describe("other shared components", () => {
  it("Drawer closes on Escape and overlay click", () => {
    const onClose = vi.fn();
    render(<Drawer open onClose={onClose} title="Finding" subtitle="SEC-UC-001"><p>body</p></Drawer>);
    expect(screen.getByRole("dialog")).toHaveAccessibleName("Finding");
    fireEvent.keyDown(document, { key: "Escape" });
    fireEvent.click(screen.getByTestId("drawer-overlay"));
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("Modal renders title, body and footer", () => {
    render(<Modal open onClose={() => {}} title="Hello" footer={<button>OK</button>}>content</Modal>);
    expect(screen.getByRole("dialog")).toHaveTextContent("content");
    expect(screen.getByRole("button", { name: "OK" })).toBeInTheDocument();
  });

  it("Tabs switch on click and arrow keys", () => {
    const onChange = vi.fn();
    render(<Tabs tabs={[{ id: "a", label: "A", count: 2 }, { id: "b", label: "B" }]} value="a" onChange={onChange}>panel</Tabs>);
    expect(screen.getByRole("tab", { name: /A/ })).toHaveAttribute("aria-selected", "true");
    fireEvent.click(screen.getByRole("tab", { name: "B" }));
    fireEvent.keyDown(screen.getByRole("tablist"), { key: "ArrowRight" });
    expect(onChange.mock.calls).toEqual([["b"], ["b"]]);
    expect(screen.getByRole("tabpanel")).toHaveTextContent("panel");
  });

  it("JsonView expands nested evidence", () => {
    render(<JsonView value={'{"count": 12, "admins": ["a", "b"], "nested": {"deep": true}}'} open={1} />);
    expect(screen.getByTestId("json-view")).toHaveTextContent("count");
    expect(screen.getByTestId("json-view")).toHaveTextContent("2 items");
    fireEvent.click(screen.getByRole("button", { name: /admins/ }));
    expect(screen.getByTestId("json-view")).toHaveTextContent('"a"');
  });

  it("Timeline, KeyValue, NotAvailable, StatusChip", () => {
    render(<>
      <Timeline items={[{ id: "1", at: "2026-12-09T05:00:00Z", title: "created", actor: "system", tone: "danger" }, { id: "2", at: null, title: "notified" }]} />
      <KeyValue items={[{ label: "Principal", value: "ava" }, { label: "Granted by", value: null }]} />
      <NotAvailable what="Cloud infrastructure cost" integration="AWS CUR export" />
      <StatusChip status="pending_approval" />
    </>);
    expect(screen.getAllByTestId("timeline-item")).toHaveLength(2);
    expect(screen.getByTestId("key-value")).toHaveTextContent("—");
    expect(screen.getByTestId("not-available")).toHaveTextContent("Cloud infrastructure cost: not available — integration required: AWS CUR export");
    expect(screen.getByTestId("status-chip")).toHaveAttribute("data-tone", "warning");
  });

  it("KpiTile formats money with its basis and colours a good delta", () => {
    inRouter(<KpiTile label="MTD billed" value={12345.6} format="usd" basis="billed" delta={-120} goodWhen="down" to="/cost" />);
    expect(screen.getByTestId("kpi-value")).toHaveTextContent("$12,346");
    expect(screen.getByTestId("basis-badge")).toHaveAttribute("data-basis", "billed");
    expect(screen.getByTestId("kpi-delta").className).toContain("text-success");
    expect(screen.getByRole("link", { name: "MTD billed" })).toHaveAttribute("href", "/cost");
  });

  it("PageHeader shows title, subtitle, pill and actions", () => {
    render(<PageHeader title="Risk Findings" subtitle="Why it matters." meta={{ source: "warehouse" }} actions={<button>Act</button>} />);
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Risk Findings");
    expect(screen.getByTestId("source-pill")).toHaveAttribute("data-source", "warehouse");
    expect(screen.getByRole("button", { name: "Act" })).toBeInTheDocument();
  });

  it("charts, flow, card, states and boundary render", () => {
    const Boom = () => { throw new Error("kaboom"); };
    vi.spyOn(console, "error").mockImplementation(() => {});
    render(<>
      <Card title="Spend">x</Card>
      <TrendChart data={[{ date: "2026-12-01", v: 1 }, { date: "2026-12-02", v: 2 }]} series={[{ key: "v", label: "V" }]} />
      <BarChart data={[{ ws: "a", v: 1 }]} x="ws" series={[{ key: "v", label: "V" }]} layout="vertical" />
      <Sparkline values={[1, 2, 3]} />
      <FlowDiagram nodes={[{ id: "a", x: 0, y: 0, title: "A" }, { id: "b", x: 300, y: 0, title: "B" }]} edges={[{ from: "a", to: "b", label: "flows" }]} width={600} height={140} />
      <EmptyState title="Nothing" /><ErrorState error="bad" /><Skeleton />
      <ErrorBoundary label="Widget"><Boom /></ErrorBoundary>
    </>);
    expect(screen.getByTestId("trend-chart")).toBeInTheDocument();
    expect(screen.getByTestId("bar-chart")).toBeInTheDocument();
    expect(screen.getAllByTestId("flow-node")).toHaveLength(2);
    expect(screen.getByTestId("error-boundary")).toHaveTextContent("Widget hit an unexpected error");
  });
});
