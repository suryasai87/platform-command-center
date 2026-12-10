// Data Model — the ER explorer (Architecture → Domains → Entities → Columns) over GET /api/data-model: UC gold Delta,
// Lakebase serving, the app store and the sandbox, with the platform sources outside the boundary. The adapter derives
// whatever a partial payload lacks (and says so); the canvas is a lazy chunk inside ErExplorer; below it, a plain
// searchable catalogue of every table so the page is useful even where the canvas cannot draw.
import { Database, KeyRound, Link2, Waypoints } from "lucide-react";
import { useMemo, useState } from "react";
import { Card, Column, DataTable, Drawer, EmptyState, ErrorState, KpiTile, PageHeader, Skeleton, SourcePill, StatusChip } from "../../components";
import { useTheme } from "../../context/Theme";
import { useApi } from "../../hooks/useApi";
import { ErExplorer, toErModel, type ErTable } from "../../modules/datamodel";

interface Row { id: string; table: ErTable; lane: string; laneRank: number; domain: string; columns: number; rows: number | null; pk: string; fks: number }

export default function DataModel() {
  const res = useApi<unknown>("/data-model");
  const { theme } = useTheme();
  const model = useMemo(() => toErModel(res.data), [res.data]);
  const [open, setOpen] = useState<ErTable | null>(null);

  const laneTitle = useMemo(() => new Map(model.lanes.map((l) => [l.id, l.title])), [model]);
  const domainName = useMemo(() => new Map(model.domains.map((d) => [d.id, d.name])), [model]);
  const fkCount = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of model.relationships) m.set(r.from.table, (m.get(r.from.table) ?? 0) + 1);
    return m;
  }, [model]);
  const rows: Row[] = useMemo(() => model.tables.map((t) => ({
    id: t.id, table: t, lane: laneTitle.get(t.lane) ?? t.lane, laneRank: model.lanes.findIndex((l) => l.id === t.lane), domain: domainName.get(t.domain) ?? t.domain, columns: t.columns.length,
    rows: t.rowCount, pk: t.primaryKey.join(", "), fks: fkCount.get(t.id) ?? 0,
  })), [model, laneTitle, domainName, fkCount]);

  const columns: Column<Row>[] = [
    { key: "id", header: "Table", mono: true, sortable: true, render: (r) => <span className="font-mono text-ui-xs">{r.id}</span> },
    { key: "label", header: "What it is", filterValue: (r) => r.table.label, render: (r) => r.table.label, sortValue: (r) => r.table.label, csvValue: (r) => r.table.label },
    { key: "lane", header: "Layer", sortable: true, sortValue: (r) => r.laneRank },
    { key: "domain", header: "Domain", sortable: true },
    { key: "columns", header: "Columns", format: "num", align: "right", sortable: true },
    { key: "rows", header: "Rows", format: "compact", align: "right", sortable: true, title: "Row count the endpoint reported (blank when it did not say)" },
    { key: "pk", header: "Primary key", mono: true },
    { key: "fks", header: "FKs", format: "num", align: "right", sortable: true, title: "Declared (or derived) logical foreign keys from this table" },
  ];

  const count = (lane: string) => model.tables.filter((t) => t.lane === lane).length;
  const meta = { source: res.source, as_of: res.as_of, degraded_reason: res.degraded_reason };
  const loading = res.loading && res.data === null;

  return (
    <div className="space-y-5" data-testid="data-model-page">
      <PageHeader title="Data Model" icon={<Waypoints size={18} />} meta={meta}
        subtitle="Architecture → domains → entities → columns of everything this app reads and writes: the platform sources it reads, the gold Delta tables, the Lakebase serving copy and the app's own store." />

      {loading ? (
        <div className="space-y-4" role="status" aria-label="Loading the data model…">
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">{Array.from({ length: 5 }).map((_, i) => <Skeleton key={i} className="h-[104px] rounded-xl" />)}</div>
          <Skeleton className="h-[520px] w-full rounded-xl" />
        </div>
      ) : res.error && res.data === null ? (
        <Card>
          <ErrorState error={res.error.status === 404 ? "The data-model endpoint (GET /api/data-model) is not deployed yet." : res.error}
            title="The data model could not load" onRetry={res.refresh} />
        </Card>
      ) : model.tables.length === 0 ? (
        <Card><EmptyState icon={<Database size={24} />} title="No tables in the data model yet"
          message="The data-model endpoint answered without any tables. Once the collector's setup job has run, the gold, serving and app-store tables appear here." /></Card>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5" data-testid="data-model-tiles">
            <KpiTile label="UC gold tables" value={count("gold")} hint="Delta · row-filtered · incl. hist_*" icon={<Database size={14} />} />
            <KpiTile label="Lakebase serving" value={count("serving")} hint="the app's read tier" icon={<Database size={14} />} />
            <KpiTile label="App store tables" value={count("app")} hint="the app's own state" icon={<Database size={14} />} />
            <KpiTile label="Domains" value={model.domains.length} hint={model.derived.domains ? "derived from the data contract" : "declared by the backend"} icon={<Waypoints size={14} />} />
            <KpiTile label="Logical foreign keys" value={model.relationships.length} hint={model.derived.relationships ? "derived by key names" : "documented, not enforced"} icon={<Link2 size={14} />} />
          </div>

          <Card testId="er-card" bodyClassName="pt-4">
            <ErExplorer model={model} filePrefix="platform-command-center-data-model" dark={theme === "dark"}
              height="min(72vh, 780px)" sourceSlot={<SourcePill {...meta} />} />
          </Card>

          <Card title="Table catalogue" icon={<KeyRound size={15} />} testId="table-catalogue"
            subtitle="Every table in the model. Click one for its columns, types, keys and comments.">
            <DataTable columns={columns} rows={rows} rowKey={(r) => r.id} onRowClick={(r) => setOpen(r.table)} exportName="platform-command-center-tables"
              initialSort={{ key: "lane", dir: "asc" }} pageSize={25} filterPlaceholder="Filter tables, layers, domains…" />
          </Card>
        </>
      )}

      <Drawer open={!!open} onClose={() => setOpen(null)} width={640} testId="table-columns-drawer"
        title={<span className="font-mono">{open?.id}</span>} subtitle={open ? `${open.label} · ${laneTitle.get(open.lane) ?? open.lane} · ${domainName.get(open.domain) ?? open.domain}` : undefined}>
        {open && (
          <div className="space-y-3">
            {open.comment && <p className="text-ui-sm text-muted-foreground">{open.comment}</p>}
            <div className="flex flex-wrap gap-1.5 text-ui-xs">
              <StatusChip status={open.store} tone={open.store === "lakebase" ? "info" : "warning"} label={open.store === "lakebase" ? "Lakebase" : "Unity Catalog"} />
              <span className="font-mono text-muted-foreground">{open.fullName}</span>
            </div>
            <table className="w-full text-ui-xs" aria-label={`Columns of ${open.name}`}>
              <thead className="border-b border-border text-left text-muted-foreground">
                <tr><th className="py-1.5 pr-2 font-semibold">Column</th><th className="py-1.5 pr-2 font-semibold">Type</th><th className="py-1.5 font-semibold">Comment</th></tr>
              </thead>
              <tbody>
                {open.columns.map((c) => (
                  <tr key={c.name} className="border-b border-border/60 align-top">
                    <td className="py-1 pr-2 font-mono">{c.pk && <KeyRound size={11} className="mr-1 inline text-warning" aria-label="primary key" />}{c.name}</td>
                    <td className="py-1 pr-2 font-mono text-muted-foreground">{c.type}{c.nullable === false ? " · not null" : ""}</td>
                    <td className="py-1 text-muted-foreground">{c.comment || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Drawer>
    </div>
  );
}
