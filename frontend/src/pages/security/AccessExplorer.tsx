import { Bot, Database, Search, User, Users, X } from "lucide-react";
import { ReactNode, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Card, EmptyState, PageHeader, Skeleton, StatusChip, Tabs } from "../../components";
import { useApi } from "../../hooks/useApi";
import { useDebounced } from "../../hooks/useDebounced";
import { withQuery } from "../../lib/api";
import { PrincipalView } from "./access/PrincipalView";
import { SecurableView, UC_TYPES, WS_TYPES } from "./access/SecurableView";
import { isUnavailable, itemsOf, NotYet, Pill, SandboxBadge, SelectFilter } from "./shared";
import type { ListData, Principal, SecurableRow } from "./types";

type Mode = "user" | "object";

function SearchBox({ value, onChange, placeholder, label }: { value: string; onChange: (v: string) => void; placeholder: string; label: string }) {
  return (
    <label className="relative flex min-w-[16rem] flex-1 items-center">
      <Search size={14} className="pointer-events-none absolute left-3 text-muted-foreground" />
      <input type="search" name={label} value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} aria-label={label} autoComplete="off"
        className="h-10 w-full rounded-lg border border-border bg-card/60 pl-9 pr-3 text-ui-sm outline-none focus:border-ring" data-testid={`search-${label.toLowerCase().replace(/\W+/g, "-")}`} />
    </label>
  );
}

function ResultList<T>({ loading, error, items, render, emptyText, what, endpoint }: {
  loading: boolean; error: Parameters<typeof isUnavailable>[0]; items: T[] | null; render: (t: T) => ReactNode; emptyText: string; what: string; endpoint: string;
}) {
  if (error && isUnavailable(error)) return <NotYet what={what} endpoint={endpoint} />;
  if (error) return <p className="text-ui-xs text-destructive">{error.message}</p>;
  if (loading && !items) return <div className="space-y-1.5">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-9 w-full" />)}</div>;
  if (!items) return null;
  if (!items.length) return <p className="py-2 text-ui-xs text-muted-foreground">{emptyText}</p>;
  return <ul className="max-h-[22rem] divide-y divide-border/60 overflow-y-auto rounded-lg border border-border" data-testid="search-results">{items.map(render)}</ul>;
}

function PrincipalPicker({ onPick }: { onPick: (key: string) => void }) {
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const dq = useDebounced(q, 300);
  const res = useApi<ListData<Principal>>(dq.trim().length >= 2 || type ? withQuery("/security/principals", { q: dq.trim(), type, limit: 25, sort: "-risk_score" }) : null);
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={q} onChange={setQ} placeholder="Search a user email, group or service principal (≥ 2 characters)…" label="Search principals" />
        <SelectFilter label="Type" name="ptype" value={type} onChange={setType} options={[{ value: "USER", label: "users" }, { value: "GROUP", label: "groups" }, { value: "SERVICE_PRINCIPAL", label: "service principals" }]} />
      </div>
      <ResultList what="Principal search" endpoint="GET /api/security/principals" loading={res.loading} error={res.error}
        items={dq.trim().length >= 2 || type ? itemsOf<Principal>(res.data) : null} emptyText="No principal matches."
        render={(p) => (
          <li key={p.principal_key}>
            <button type="button" onClick={() => onPick(p.principal_key)} className="flex w-full items-center gap-3 px-3 py-2 text-left hover:bg-accent focus-visible:bg-accent" data-testid="principal-result">
              <span className="text-muted-foreground">{p.principal_type === "GROUP" ? <Users size={15} /> : p.principal_type === "SERVICE_PRINCIPAL" ? <Bot size={15} /> : <User size={15} />}</span>
              <span className="min-w-0 flex-1"><span className="block truncate text-ui-sm font-semibold">{p.display_name || p.name}</span><span className="block truncate font-mono text-ui-2xs text-muted-foreground">{p.principal_key}</span></span>
              {p.active === false && <Pill tone="warning">inactive</Pill>}
              {p.privilege_tier && <StatusChip status={p.privilege_tier} tone={p.privilege_tier === "admin" || p.privilege_tier === "owner" ? "danger" : "neutral"} />}
            </button>
          </li>
        )} />
    </div>
  );
}

function SecurablePicker({ onPick }: { onPick: (type: string, name: string) => void }) {
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const dq = useDebounced(q, 300);
  const res = useApi<ListData<SecurableRow>>(dq.trim().length >= 2 || type ? withQuery("/security/securables", { q: dq.trim(), type, limit: 25 }) : null);
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={q} onChange={setQ} placeholder="Search a catalog, schema, table, volume, location or workspace object…" label="Search securables" />
        <SelectFilter label="Type" name="stype" value={type} onChange={setType}
          options={[...UC_TYPES.map((t) => ({ value: t, label: t.toLowerCase().replace(/_/g, " ") })), ...WS_TYPES.map((t) => ({ value: t, label: `ws · ${t.replace(/_/g, " ")}` }))]} />
      </div>
      <ResultList what="Securable search" endpoint="GET /api/security/securables" loading={res.loading} error={res.error}
        items={dq.trim().length >= 2 || type ? itemsOf<SecurableRow>(res.data) : null} emptyText="No securable matches."
        render={(s) => (
          <li key={`${s.securable_type}:${s.securable}`}>
            <button type="button" onClick={() => onPick(s.securable_type, s.securable)} className="flex w-full items-center gap-3 px-3 py-2 text-left hover:bg-accent focus-visible:bg-accent" data-testid="securable-result">
              <Database size={15} className="shrink-0 text-muted-foreground" />
              <span className="min-w-0 flex-1"><span className="block truncate font-mono text-ui-sm">{s.label ?? s.securable}</span><span className="block text-ui-2xs text-muted-foreground">{s.domain === "workspace" ? `workspace ${s.securable_type}${s.object_id && s.object_id !== s.label ? ` ${s.object_id}` : ""}` : s.securable_type} · owner {s.owner ?? "—"} · {s.grant_count ?? 0} grants{s.sensitive_grant_count ? ` (${s.sensitive_grant_count} sensitive)` : ""}</span></span>
              {s.data_sensitivity && <Pill tone="danger">{s.data_sensitivity}</Pill>}
              <SandboxBadge on={s.is_sandbox} />
            </button>
          </li>
        )} />
    </div>
  );
}

export default function AccessExplorer() {
  const [sp, setSp] = useSearchParams();
  const principal = sp.get("principal");
  const securable = sp.get("securable");
  const stype = sp.get("type") ?? "";
  const mode: Mode = (sp.get("mode") as Mode) ?? (securable && !principal ? "object" : "user");
  const setMode = (m: Mode) => { const n = new URLSearchParams(sp); n.set("mode", m); setSp(n); };
  const pickPrincipal = (k: string) => { const n = new URLSearchParams(sp); n.set("mode", "user"); n.set("principal", k); setSp(n); };
  const pickSecurable = (t: string, name: string) => { const n = new URLSearchParams(sp); n.set("mode", "object"); n.set("securable", name); n.set("type", t); setSp(n); };
  const clear = (k: "principal" | "securable") => { const n = new URLSearchParams(sp); n.delete(k); if (k === "securable") n.delete("type"); setSp(n); };

  return (
    <div data-testid="access-explorer">
      <PageHeader title="Access Explorer" icon={<Search size={18} />} eyebrow="Security & Governance"
        subtitle="Who can do what, and how: effective access with the permission path for every row — principal → groups → grant → inheritance. Revoke direct grants in place; inherited rows say where to revoke." />
      <Tabs label="Explorer mode" value={mode} onChange={setMode} testId="access-tabs"
        tabs={[{ id: "user", label: "By principal", icon: <User size={14} /> }, { id: "object", label: "By object", icon: <Database size={14} /> }]}>
        {mode === "user" ? (
          principal ? (
            <div className="space-y-3">
              <div className="flex items-center gap-2 text-ui-xs">
                <span className="text-muted-foreground">Principal</span><span className="font-mono">{principal}</span>
                <button type="button" onClick={() => clear("principal")} className="inline-flex items-center gap-1 rounded border border-border px-1.5 py-0.5 hover:bg-accent" data-testid="clear-principal"><X size={11} /> change</button>
              </div>
              <PrincipalView key={principal} principalKey={principal} />
            </div>
          ) : (
            <Card title="Find a principal" subtitle="Users, groups and service principals known to the estate (SCIM + UC grantees)">
              <PrincipalPicker onPick={pickPrincipal} />
              <div className="mt-3"><EmptyState compact icon={<User size={18} />} title="Pick a principal" message="Its profile (admin roles, groups with nesting paths, entitlements, capabilities, dormancy, findings, SoD) and effective access appear here. Deep-link with ?principal=USER:name@example.com." /></div>
            </Card>
          )
        ) : securable ? (
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-ui-xs">
              <span className="text-muted-foreground">Object</span><span className="font-mono">{stype ? `${stype} · ` : ""}{securable}</span>
              <button type="button" onClick={() => clear("securable")} className="inline-flex items-center gap-1 rounded border border-border px-1.5 py-0.5 hover:bg-accent" data-testid="clear-securable"><X size={11} /> change</button>
            </div>
            <SecurableView key={`${stype}:${securable}`} type={stype} name={securable} />
          </div>
        ) : (
          <Card title="Find an object" subtitle="Unity Catalog securables and workspace objects with permissions">
            <SecurablePicker onPick={pickSecurable} />
            <div className="mt-3"><EmptyState compact icon={<Database size={18} />} title="Pick an object" message="Owners, direct grants, inherited grants from ancestors, effective principals by group, privileged holders, findings and recent changes appear here. Deep-link with ?securable=catalog.schema.table&type=TABLE." /></div>
          </Card>
        )}
      </Tabs>
    </div>
  );
}
