import { motion } from "framer-motion";
import { ClipboardCheck } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Card, DataTable, Drawer, EmptyState, JsonView, KpiTile, PageHeader, Segmented, StatusChip } from "../../components";
import type { Column, Tone } from "../../components";
import { useApi } from "../../hooks/useApi";
import { findingRoute, Loadable } from "./shared";
import type { ComplianceControl, ComplianceData } from "./types";

const STATUS: { id: ComplianceControl["status"]; label: string; tone: Tone }[] = [
  { id: "pass", label: "pass", tone: "success" },
  { id: "fail", label: "fail", tone: "danger" },
  { id: "partial", label: "partial", tone: "warning" },
  { id: "not_assessed", label: "not assessed", tone: "neutral" },
];
const toneOf = (s: string): Tone => STATUS.find((x) => x.id === s)?.tone ?? "neutral";
const CELL: Record<string, string> = {
  pass: "bg-success/15 text-success", fail: "bg-destructive/15 text-destructive", partial: "bg-warning/15 text-warning", not_assessed: "bg-muted text-muted-foreground",
};

function evidenceValue(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (Array.isArray(v)) return v.length > 3 ? `${v.length} items` : v.map(String).join(", ");
  if (typeof v === "object") return Object.entries(v as Record<string, unknown>).filter(([, x]) => x !== 0 && x !== null).map(([k, x]) => (typeof x === "number" ? `${x} ${k}` : typeof x === "object" ? `${k} …` : `${k} ${String(x)}`)).join(", ") || "none";
  return String(v);
}

function evidenceChips(e: Record<string, unknown> | null | undefined) {
  if (!e) return null;
  return (
    <div className="flex flex-wrap gap-1">
      {Object.entries(e).slice(0, 4).map(([k, v]) => (
        <span key={k} className="rounded bg-muted px-1.5 py-px font-mono text-ui-2xs">{k.replace(/_/g, " ")}: {evidenceValue(v)}</span>
      ))}
    </div>
  );
}

export default function Compliance() {
  const res = useApi<ComplianceData>("/security/compliance");
  const d = res.data && typeof res.data === "object" && "controls" in res.data ? res.data : null;
  const [fw, setFw] = useState<string>("all");
  const [status, setStatus] = useState<string>("");
  const [open, setOpen] = useState<ComplianceControl | null>(null);
  const frameworks = d?.frameworks?.length ? d.frameworks : Array.from(new Set((d?.controls ?? []).map((c) => c.framework)));
  const rows = useMemo(() => (d?.controls ?? []).filter((c) => (fw === "all" || c.framework === fw) && (!status || c.status === status)), [d, fw, status]);
  const matrix = useMemo(() => frameworks.map((f) => ({ framework: f, ...Object.fromEntries(STATUS.map((s) => [s.id, (d?.controls ?? []).filter((c) => c.framework === f && c.status === s.id).length])) })), [d, frameworks]);

  const cols: Column<ComplianceControl>[] = [
    { key: "framework", header: "Framework", render: (c) => <span className="whitespace-nowrap text-ui-xs font-semibold">{c.framework}</span> },
    { key: "control_id", header: "Control", mono: true, required: true },
    { key: "title", header: "Title", render: (c) => <span className="text-ui-sm">{c.title}</span> },
    { key: "status", header: "Status", required: true, render: (c) => <StatusChip status={c.status} tone={toneOf(c.status)} label={c.status.replace(/_/g, " ")} />, sortValue: (c) => ["fail", "partial", "not_assessed", "pass"].indexOf(c.status) },
    { key: "rationale", header: "Rationale", render: (c) => <span className="line-clamp-2 max-w-[28rem] text-ui-xs text-muted-foreground">{c.rationale ?? "—"}</span> },
    { key: "evidence", header: "Evidence", sortable: false, render: (c) => evidenceChips(c.evidence), csvValue: (c) => JSON.stringify(c.evidence ?? {}) },
    { key: "finding_ids", header: "Findings", sortValue: (c) => c.finding_ids?.length ?? 0, csvValue: (c) => (c.finding_ids ?? []).join(" "),
      render: (c) => c.finding_ids?.length ? <span className="num font-semibold text-destructive">{c.finding_ids.length}</span> : <span className="text-muted-foreground">0</span> },
  ];

  return (
    <div data-testid="compliance-page">
      <PageHeader title="Compliance" icon={<ClipboardCheck size={18} />} eyebrow="Security & Governance" meta={res}
        subtitle="Controls mapped to SOC 2, ISO 27001, NIST 800-53 and HIPAA, assessed from live findings and workflow evidence (certifications completed, approvals enforced, audit chain verified). Not an audit opinion — evidence for one." />
      <Loadable res={res} what="Compliance controls" endpoint="GET /api/security/compliance" compact={false}>
        {() => d ? (
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4" data-testid="compliance-summary">
              {STATUS.map((s) => (
                <button key={s.id} type="button" onClick={() => setStatus(status === s.id ? "" : s.id)} aria-pressed={status === s.id} className={`text-left ${status === s.id ? "rounded-xl ring-2 ring-ring" : ""}`}>
                  <KpiTile label={s.label} value={d.summary?.[s.id as keyof ComplianceData["summary"]] ?? 0} tone={s.id === "fail" ? "danger" : s.id === "partial" ? "warning" : s.id === "pass" ? "success" : "default"} testId={`summary-${s.id}`} />
                </button>
              ))}
            </div>
            <Card title="Frameworks × status" subtitle="Click a cell to filter the controls" testId="compliance-matrix">
              <div className="overflow-x-auto">
                <table className="w-full min-w-[32rem] table-fixed border-separate border-spacing-1 text-ui-sm">
                  <thead><tr><th className="w-[28%] text-left text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Framework</th>{STATUS.map((s) => <th key={s.id} className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">{s.label}</th>)}</tr></thead>
                  <tbody>
                    {matrix.map((m, i) => (
                      <motion.tr key={m.framework} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3, ease: "easeOut", delay: i * 0.05 }}>
                        <td className="pr-3 font-semibold">{m.framework}</td>
                        {STATUS.map((s) => {
                          const n = (m as Record<string, number | string>)[s.id] as number;
                          const on = fw === m.framework && status === s.id;
                          return (
                            <td key={s.id}>
                              <button type="button" onClick={() => { setFw(on ? "all" : m.framework); setStatus(on ? "" : s.id); }} aria-label={`${m.framework} ${s.label}: ${n}`}
                                className={`num w-full rounded-md py-2 text-center font-semibold ${n ? CELL[s.id] : "bg-muted/40 text-muted-foreground/60"} ${on ? "ring-2 ring-ring" : ""}`} data-testid="matrix-cell">{n}</button>
                            </td>
                          );
                        })}
                      </motion.tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
            <Card title="Controls" testId="controls-card"
              actions={<Segmented label="Framework" size="sm" value={fw} onChange={setFw} options={[{ value: "all", label: "All" }, ...frameworks.map((f) => ({ value: f, label: f }))]} />}>
              <DataTable columns={cols} rows={rows} rowKey={(c) => `${c.framework}:${c.control_id}`} onRowClick={setOpen} exportName="compliance-controls" dense testId="controls-table"
                initialSort={{ key: "status", dir: "asc" }} empty={<EmptyState compact title="No controls match" message="Clear the framework / status filter." />} />
            </Card>
          </div>
        ) : null}
      </Loadable>
      <Drawer open={!!open} onClose={() => setOpen(null)} title={open ? `${open.framework} ${open.control_id}` : ""} subtitle={open?.title} testId="control-drawer">
        {open && (
          <div className="space-y-4">
            <StatusChip status={open.status} tone={toneOf(open.status)} label={open.status.replace(/_/g, " ")} />
            <section><h3 className="mb-1 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Rationale</h3><p className="text-ui-sm leading-relaxed">{open.rationale ?? "—"}</p></section>
            <section><h3 className="mb-1 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Evidence</h3><JsonView value={open.evidence ?? {}} open={2} /></section>
            <section>
              <h3 className="mb-1 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Linked findings ({open.finding_ids?.length ?? 0})</h3>
              {open.finding_ids?.length ? <ul className="space-y-0.5">{open.finding_ids.map((id) => <li key={id}><Link to={findingRoute(id)} className="font-mono text-ui-xs text-primary hover:underline">{id}</Link></li>)}</ul>
                : <p className="text-ui-xs text-muted-foreground">None.</p>}
            </section>
          </div>
        )}
      </Drawer>
    </div>
  );
}
