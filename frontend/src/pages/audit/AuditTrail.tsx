import { AnimatePresence, motion } from "framer-motion";
import { Download, Link2, ScrollText, ShieldCheck, ShieldX } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Button, Card, DataTable, Drawer, EmptyState, JsonView, KeyValue, PageHeader, StatusChip } from "../../components";
import type { Column } from "../../components";
import type { AuditRow } from "../../components/remediation";
import { useMe } from "../../context/Me";
import { useApi } from "../../hooks/useApi";
import { useDebounced } from "../../hooks/useDebounced";
import { apiUrl, errorMessage, get, withQuery } from "../../lib/api";
import { ago, dateTime } from "../../lib/format";
import { alertRoute, findingRoute, itemsOf, Loadable } from "../security/shared";
import type { ListData } from "../security/types";

interface VerifyResult { ok: boolean; checked: number; first_bad_seq: number | null; head_hash: string | null; verified_at: string }

function subjectLink(type: string | null, id: string | null) {
  if (!type || !id) return null;
  const to = type === "request" || type === "remediation_request" ? `/remediation/${encodeURIComponent(id)}`
    : type === "alert" ? alertRoute(id) : type === "finding" ? findingRoute(id)
    : type === "campaign" || type === "certification" ? `/security/certifications/${encodeURIComponent(id)}` : null;
  return to ? <Link to={to} onClick={(e) => e.stopPropagation()} className="font-mono text-ui-2xs text-primary hover:underline">{id.slice(0, 22)}</Link> : <span className="font-mono text-ui-2xs">{id.slice(0, 22)}</span>;
}

const FILTERS = ["actor", "action", "subject_type", "subject_id", "since", "until"] as const;

export default function AuditTrail() {
  const [sp, setSp] = useSearchParams();
  const { can } = useMe();
  const auditor = can("auditor");
  const [draft, setDraft] = useState<Record<string, string>>(() => Object.fromEntries(FILTERS.map((k) => [k, sp.get(k) ?? ""])));
  const debounced = useDebounced(draft, 350);
  useEffect(() => {
    const n = new URLSearchParams(sp);
    let changed = false;
    for (const k of FILTERS) { const v = debounced[k] ?? ""; if ((sp.get(k) ?? "") !== v) { changed = true; if (v) n.set(k, v); else n.delete(k); } }
    if (changed) setSp(n, { replace: true });
  }, [debounced]); // eslint-disable-line react-hooks/exhaustive-deps
  const filters = Object.fromEntries(FILTERS.map((k) => [k, sp.get(k) ?? ""]));
  const res = useApi<ListData<AuditRow>>(withQuery("/audit", { ...filters, limit: 1000 }));
  const rows = useMemo(() => itemsOf<AuditRow>(res.data), [res.data]);
  const [verify, setVerify] = useState<VerifyResult | null>(null);
  const [verifyErr, setVerifyErr] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [open, setOpen] = useState<AuditRow | null>(null);

  const runVerify = async () => {
    setVerifying(true); setVerifyErr(null);
    try { const r = await get<VerifyResult>("/audit/verify"); setVerify(r.data); } catch (e) { setVerify(null); setVerifyErr(errorMessage(e)); } finally { setVerifying(false); }
  };
  const exportHref = apiUrl(withQuery("/audit/export", { format: "csv", ...filters }));

  const cols: Column<AuditRow>[] = [
    { key: "seq", header: "Seq", format: "num", width: 70, required: true },
    { key: "at", header: "When", render: (r) => <span title={dateTime(r.at)} className="whitespace-nowrap text-ui-xs">{dateTime(r.at)}</span> },
    { key: "actor", header: "Actor", mono: true },
    { key: "action", header: "Action", required: true, render: (r) => /BREAK_GLASS/i.test(r.action) ? <StatusChip status={r.action} tone="danger" label={r.action} /> : <span className="font-mono text-ui-xs font-semibold">{r.action}</span> },
    { key: "subject", header: "Subject", sortValue: (r) => `${r.subject_type}:${r.subject_id}`, render: (r) => <span className="flex items-center gap-1.5"><span className="text-ui-2xs text-muted-foreground">{r.subject_type ?? "—"}</span>{subjectLink(r.subject_type, r.subject_id)}</span> },
    { key: "actor_roles", header: "Roles", render: (r) => <span className="text-ui-2xs text-muted-foreground">{(r.actor_roles ?? []).join(", ") || "—"}</span>, hidden: true },
    { key: "hash", header: "Hash chain", sortable: false, render: (r) => (
      <span className="inline-flex items-center gap-1 font-mono text-ui-2xs text-muted-foreground" title={`prev ${r.prev_hash ?? "genesis"}\nhash ${r.hash ?? "—"}`}>
        {r.prev_hash ? r.prev_hash.slice(0, 8) : "genesis"} <Link2 size={10} /> <span className="text-foreground">{r.hash ? r.hash.slice(0, 8) : "—"}</span>
      </span>
    ) },
  ];

  return (
    <div data-testid="audit-page">
      <PageHeader title="Audit Trail" icon={<ScrollText size={18} />} eyebrow="Operations" meta={res}
        subtitle="Tamper-evident, hash-chained record of every decision and change in this app: role grants, triage, requests, approvals (incl. BREAK_GLASS), executions, exports. UPDATE/DELETE are revoked; Verify recomputes the chain."
        actions={<>
          <Button icon={<ShieldCheck size={14} />} onClick={runVerify} disabled={!auditor || verifying} title={auditor ? "Recompute every hash in the chain" : "Needs the auditor role (or platform admin)"} data-testid="verify-chain">
            {verifying ? "Verifying…" : "Verify chain"}
          </Button>
          {auditor ? (
            <a href={exportHref} download className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card/60 px-3.5 py-2 text-ui-sm font-semibold hover:bg-accent" data-testid="audit-export"
              title="Server-side CSV of the filtered trail (the export itself is logged as evidence)"><Download size={14} /> Export CSV</a>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-lg border border-border px-3.5 py-2 text-ui-sm text-muted-foreground opacity-60" title="Needs the auditor role (or platform admin)" data-testid="audit-export-disabled"><Download size={14} /> Export CSV</span>
          )}
        </>} />

      <AnimatePresence>
        {(verify || verifyErr) && (
          <motion.div initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.35, ease: "easeOut" }}
            className={`mb-4 flex items-start gap-3 rounded-xl border px-4 py-3 ${verifyErr ? "border-destructive/40 bg-destructive/8" : verify?.ok ? "border-success/45 bg-success/10" : "border-destructive/50 bg-destructive/12"}`}
            role="status" data-testid="verify-result" data-ok={verify?.ok ? "true" : "false"}>
            {verify?.ok ? <ShieldCheck size={20} className="mt-0.5 shrink-0 text-success" /> : <ShieldX size={20} className="mt-0.5 shrink-0 text-destructive" />}
            <div className="min-w-0 text-ui-sm">
              {verifyErr ? <><div className="font-bold text-destructive">Verification could not run</div><div className="text-ui-xs text-muted-foreground">{verifyErr}</div></>
                : verify?.ok ? <><div className="font-bold text-success">Chain intact — {verify.checked.toLocaleString()} entries verified</div>
                  <div className="break-all font-mono text-ui-2xs text-muted-foreground">head {verify.head_hash ?? "—"} · {dateTime(verify.verified_at)}</div></>
                : verify ? <><div className="font-bold text-destructive">Chain broken at seq {verify.first_bad_seq ?? "?"}</div>
                  <div className="text-ui-xs text-muted-foreground">{verify.checked.toLocaleString()} entries checked; the entry at seq {verify.first_bad_seq} does not hash to its recorded value — treat the trail after it as untrusted and investigate.</div>
                  <div className="break-all font-mono text-ui-2xs text-muted-foreground">head {verify.head_hash ?? "—"}</div></> : null}
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {!auditor && (
        <div className="mb-3 rounded-lg border border-border bg-muted/30 px-3 py-2 text-ui-xs text-muted-foreground" data-testid="own-entries-note">
          You see your own entries only. The full trail, chain verification and export need the <span className="font-semibold">auditor</span> role (or platform admin).
        </div>
      )}

      <Card testId="audit-card">
        <form className="mb-3 grid gap-2 sm:grid-cols-3 xl:grid-cols-6" onSubmit={(e) => e.preventDefault()} data-testid="audit-filters">
          {FILTERS.map((k) => (
            <label key={k} className="block space-y-0.5 text-ui-xs">
              <span className="font-semibold text-muted-foreground">{k.replace(/_/g, " ")}</span>
              <input name={k} type={k === "since" || k === "until" ? "date" : "search"} value={draft[k] ?? ""} onChange={(e) => setDraft((d) => ({ ...d, [k]: e.target.value }))}
                aria-label={`Filter ${k.replace(/_/g, " ")}`} className="h-8 w-full rounded-lg border border-border bg-card/60 px-2 text-ui-xs outline-none focus:border-ring" />
            </label>
          ))}
        </form>
        <Loadable res={res} what="Audit trail" endpoint="GET /api/audit">
          {() => <DataTable columns={cols} rows={rows} rowKey={(r) => String(r.seq)} onRowClick={setOpen} exportName={false} dense testId="audit-table"
            initialSort={{ key: "seq", dir: "desc" }} empty={<EmptyState title="No audit entries" message="Nothing matches these filters." />} />}
        </Loadable>
      </Card>

      <Drawer open={!!open} onClose={() => setOpen(null)} title={open ? `#${open.seq} ${open.action}` : ""} subtitle={open ? `${dateTime(open.at)} · ${ago(open.at)}` : null} testId="audit-drawer">
        {open && (
          <div className="space-y-4">
            <KeyValue columns={2} items={[
              { label: "Actor", value: open.actor, mono: true },
              { label: "Roles", value: (open.actor_roles ?? []).join(", ") },
              { label: "Subject", value: <span className="flex items-center gap-1.5">{open.subject_type} {subjectLink(open.subject_type, open.subject_id)}</span> },
              { label: "IP / agent", value: [open.ip, open.user_agent].filter(Boolean).join(" · ") || null, mono: true },
              { label: "Previous hash", value: <span className="break-all font-mono text-ui-2xs">{open.prev_hash ?? "genesis"}</span>, wide: true },
              { label: "Hash", value: <span className="break-all font-mono text-ui-2xs">{open.hash ?? "—"}</span>, wide: true },
            ]} />
            <section><h3 className="mb-1 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Detail</h3><JsonView value={open.detail ?? {}} open={2} /></section>
          </div>
        )}
      </Drawer>
    </div>
  );
}
