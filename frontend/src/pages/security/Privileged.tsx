import { BadgeCheck, EyeOff, KeyRound } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Button, Card, DataTable, EmptyState, FilterChip, PageHeader, PermissionPath, StatusChip } from "../../components";
import type { Column } from "../../components";
import { useApi } from "../../hooks/useApi";
import { useDebounced } from "../../hooks/useDebounced";
import { withQuery } from "../../lib/api";
import { ago, dateTime, humanize } from "../../lib/format";
import { CreateCampaignModal } from "./certifications/CreateCampaignModal";
import { facetsOf, itemsOf, Loadable, PrincipalLink, SandboxBadge, SecurableLink, useSecWrite } from "./shared";
import type { ListData, PrivilegedRow } from "./types";

export const DORMANT_DAYS = 30;
const KINDS = ["WORKSPACE_ADMIN", "METASTORE_ADMIN", "ACCOUNT_ADMIN", "CATALOG_OWNER", "METASTORE_PRIVILEGE", "MANAGE_GRANT", "ALL_PRIVILEGES_CATALOG",
  "WORKSPACE_OBJECT_MANAGE", "SECRET_SCOPE_MANAGE", "TOKEN_ADMIN", "ENTITLEMENT_CLUSTER_CREATE"];

export default function Privileged() {
  const [sp, setSp] = useSearchParams();
  const kind = sp.get("kind") ?? "";
  const dormant = !!sp.get("dormant") && sp.get("dormant") !== "0" && sp.get("dormant") !== "false";
  const setP = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); };
  const [q, setQ] = useState(sp.get("q") ?? "");
  const dq = useDebounced(q, 300);
  useEffect(() => { if (dq !== (sp.get("q") ?? "")) setP("q", dq); }, [dq]); // eslint-disable-line react-hooks/exhaustive-deps

  const res = useApi<ListData<PrivilegedRow>>(withQuery("/security/privileged", { kind, dormant: dormant ? "true" : "", q: sp.get("q") ?? "", limit: 1000 }));
  const rows = useMemo(() => itemsOf<PrivilegedRow>(res.data), [res.data]);
  const facets = facetsOf(res.data);
  const kindFacet = facets.kind ?? facets.privilege_kind ?? {};
  const blocker = useSecWrite();
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [campaign, setCampaign] = useState(false);
  useEffect(() => { setSel(new Set()); }, [kind, dormant]);
  const selectedKeys = useMemo(() => Array.from(new Set(rows.filter((r) => sel.has(r.priv_key)).map((r) => r.principal_key))), [rows, sel]);
  const allOn = rows.length > 0 && rows.every((r) => sel.has(r.priv_key));

  const cols: Column<PrivilegedRow>[] = [
    { key: "select", label: "Select", sortable: false, required: true, width: 36, csvValue: () => "",
      header: <input type="checkbox" aria-label="Select all rows" checked={allOn} onChange={(e) => setSel(e.target.checked ? new Set(rows.map((r) => r.priv_key)) : new Set())} data-testid="priv-select-all" />,
      render: (r) => <input type="checkbox" aria-label={`Select ${r.principal_name}`} checked={sel.has(r.priv_key)} data-testid="priv-select"
        onChange={() => setSel((s) => { const n = new Set(s); if (n.has(r.priv_key)) n.delete(r.priv_key); else n.add(r.priv_key); return n; })} /> },
    { key: "principal_name", header: "Identity", required: true, render: (r) => (
      <div><PrincipalLink principalKey={r.principal_key} label={r.principal_name} /><div className="text-ui-2xs text-muted-foreground">{humanize(r.principal_type)}</div></div>
    ) },
    { key: "privilege_kind", header: "Privilege", render: (r) => <StatusChip status={r.privilege_kind} tone={/ADMIN/.test(r.privilege_kind) ? "danger" : /OWNER|MANAGE|ALL_PRIV/.test(r.privilege_kind) ? "warning" : "info"} label={r.privilege_kind.replace(/_/g, " ")} /> },
    { key: "target", header: "Target", render: (r) => <span className="flex items-center gap-1.5">{r.target_type && <span className="text-ui-2xs text-muted-foreground">{r.target_type}</span>}<SecurableLink type={r.target_type} name={r.target} /><SandboxBadge on={r.is_sandbox} /></span> },
    { key: "source", header: "Source", render: (r) => <span className="text-ui-xs">{r.source ?? "—"}</span> },
    { key: "path", header: "Path", sortable: false, hidden: false, render: (r) => <PermissionPath path={r.path} compact />, csvValue: (r) => (typeof r.path === "string" ? r.path : JSON.stringify(r.path ?? "")) },
    { key: "granted_at", header: "Granted", render: (r) => r.granted_at ? <div className="text-ui-xs"><div title={dateTime(r.granted_at)}>{ago(r.granted_at)}</div>{r.granted_by && <div className="font-mono text-ui-2xs text-muted-foreground">by {r.granted_by}</div>}</div>
      : <span className="text-ui-2xs italic text-muted-foreground" title="No grant event in the 90-day audit window or snapshot history">unknown (before audit window)</span>,
      csvValue: (r) => r.granted_at ?? "unknown" },
    { key: "last_activity_at", header: "Last activity", render: (r) => r.last_activity_at ? <span title={dateTime(r.last_activity_at)} className="text-ui-xs">{ago(r.last_activity_at)}</span> : <span className="text-ui-2xs text-muted-foreground">none in window</span> },
    { key: "dormant_days", header: "Dormant", format: "num", render: (r) => r.dormant_days === null || r.dormant_days === undefined ? <span className="text-ui-2xs text-muted-foreground">≥ window</span>
      : <span className={`num ${r.dormant_days >= DORMANT_DAYS ? "font-semibold text-warning" : ""}`}>{r.dormant_days} d</span> },
  ];

  return (
    <div data-testid="privileged-page">
      <PageHeader title="Privileged Access" icon={<KeyRound size={18} />} eyebrow="Security & Governance" meta={res}
        subtitle="Every standing privilege that can change the platform or read everything: admins, owners, MANAGE / ALL PRIVILEGES, sensitive entitlements — with the path that grants it and whether it is still used."
        actions={<Button variant="primary" icon={<BadgeCheck size={14} />} disabled={!selectedKeys.length || !!blocker} title={blocker ?? (!selectedKeys.length ? "Select identities first" : undefined)}
          onClick={() => setCampaign(true)} data-testid="start-campaign">Start certification campaign{selectedKeys.length ? ` (${selectedKeys.length})` : ""}</Button>} />
      <Card testId="privileged-card">
        <div className="mb-3 flex flex-wrap items-center gap-1.5" data-testid="kind-facets">
          {(Object.keys(kindFacet).length ? Object.keys(kindFacet).sort((a, b) => (kindFacet[b] ?? 0) - (kindFacet[a] ?? 0)) : KINDS).map((k) => (
            <FilterChip key={k} active={!kind || kind === k} onClick={() => setP("kind", kind === k ? "" : k)} count={kindFacet[k]}>{k.replace(/_/g, " ").toLowerCase()}</FilterChip>
          ))}
          <span className="mx-1 h-4 w-px bg-border" />
          <FilterChip active={dormant} onClick={() => setP("dormant", dormant ? "" : "1")} color="hsl(var(--warning))"><EyeOff size={11} /> dormant ≥ {DORMANT_DAYS} d</FilterChip>
          <label className="ml-auto flex items-center gap-1.5 text-ui-xs">
            <span className="font-semibold text-muted-foreground">Search</span>
            <input type="search" name="priv-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="identity or target…" aria-label="Search privileged identities"
              className="h-8 w-56 rounded-lg border border-border bg-card/60 px-2.5 text-ui-sm outline-none focus:border-ring" />
          </label>
        </div>
        <Loadable res={res} what="Privileged identities" endpoint="GET /api/security/privileged">
          {() => <DataTable columns={cols} rows={rows} rowKey={(r) => r.priv_key} exportName="privileged-identities" dense testId="privileged-table"
            empty={<EmptyState title="No privileged identities match" message={kind || dormant ? "Clear a filter to see more." : "The collector reported no privileged identities."} />} />}
        </Loadable>
      </Card>
      <CreateCampaignModal open={campaign} onClose={() => setCampaign(false)} defaultName={`Privileged access review — ${new Date().toISOString().slice(0, 10)}`}
        preset={{ privileged_only: true, principal_keys: selectedKeys }} />
    </div>
  );
}
