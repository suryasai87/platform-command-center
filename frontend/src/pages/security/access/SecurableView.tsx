import { Crown, Database, ShieldAlert, Users } from "lucide-react";
import { Link } from "react-router-dom";
import { Card, DataTable, KeyValue, PermissionPath, SeverityBadge, SkeletonCard, StatusChip } from "../../../components";
import type { Column } from "../../../components";
import { RemediateButton } from "../../../components/remediation";
import { useApi } from "../../../hooks/useApi";
import { withQuery } from "../../../lib/api";
import { ago } from "../../../lib/format";
import { findingRoute, Loadable, Pill, PrincipalLink, SandboxBadge, SecurableLink } from "../shared";
import { ancestorType } from "./PrincipalView";
import type { GrantRow, SecurableAccess } from "../types";

export const UC_TYPES = ["CATALOG", "SCHEMA", "TABLE", "VOLUME", "FUNCTION", "EXTERNAL_LOCATION", "STORAGE_CREDENTIAL", "CONNECTION", "METASTORE"];
export const WS_TYPES = ["cluster", "sql_warehouse", "job", "pipeline", "serving_endpoint", "app", "instance_pool", "cluster_policy", "secret_scope", "directory", "repo", "dashboard", "genie_space", "lakebase_project", "tokens", "passwords"];
export const isWorkspaceType = (t: string | null | undefined) => !!t && WS_TYPES.includes(t.toLowerCase()) && !UC_TYPES.includes(t);

function g(row: GrantRow) {
  return {
    principalKey: row.principal_key,
    who: row.grantee ?? row.principal_name ?? row.principal_key ?? "",
    privilege: row.privilege ?? row.permission_level ?? "",
    type: row.securable_type ?? row.object_type ?? "",
    name: row.securable_full_name ?? row.securable ?? row.object_id ?? "",
  };
}

function revokeFor(row: GrantRow, wsObject: boolean): { action_type: string; params: Record<string, unknown> } {
  const x = g(row);
  return wsObject
    ? { action_type: "ws_acl_remove", params: { object_type: row.object_type ?? x.type, object_id: row.object_id ?? x.name, principal: x.who, permission_level: x.privilege } }
    : { action_type: "uc_revoke", params: { securable_type: x.type, securable_full_name: x.name, principal: x.who, privileges: [x.privilege] } };
}

export function SecurableView({ type, name }: { type: string; name: string }) {
  const res = useApi<SecurableAccess>(withQuery("/security/securables/access", { type, name }));
  const d = res.data && typeof res.data === "object" && "securable" in res.data ? res.data : null;
  const ws = isWorkspaceType(type);

  const directCols: Column<GrantRow>[] = [
    { key: "grantee", header: "Principal", required: true, render: (r) => <span className="flex items-center gap-1.5"><PrincipalLink principalKey={r.principal_key ?? null} label={g(r).who} />{r.is_broad_grantee && <Pill tone="warning">broad</Pill>}</span>, csvValue: (r) => g(r).who },
    { key: "grantee_type", header: "Type", render: (r) => <span className="text-ui-2xs text-muted-foreground">{r.grantee_type ?? "—"}</span> },
    { key: "privilege", header: "Privilege", render: (r) => <span className={`font-mono text-ui-xs font-semibold ${r.is_sensitive ? "text-db-lava" : ""}`}>{g(r).privilege}</span>, csvValue: (r) => g(r).privilege },
    { key: "grantor", header: "Grantor", mono: true, hidden: true },
    { key: "action", header: "Remediate", sortable: false, required: true, csvValue: () => "", render: (r) => {
      if (r.is_ownership || g(r).privilege === "OWNER" || g(r).privilege === "IS_OWNER") return <span className="text-ui-2xs text-muted-foreground">ownership — transfer instead</span>;
      const a = revokeFor(r, ws);
      return <RemediateButton origin_type="manual" origin_id={r.grant_key ?? null} action_type={a.action_type} params={a.params} mode={r.is_sandbox ? "live" : "dry_run"} testId="securable-revoke" onChanged={res.refresh} />;
    } },
  ];
  const inheritedCols: Column<GrantRow>[] = [
    { key: "grantee", header: "Principal", required: true, render: (r) => <PrincipalLink principalKey={r.principal_key ?? null} label={g(r).who} />, csvValue: (r) => g(r).who },
    { key: "privilege", header: "Privilege", render: (r) => <span className={`font-mono text-ui-xs font-semibold ${r.is_sensitive ? "text-db-lava" : ""}`}>{g(r).privilege}</span>, csvValue: (r) => g(r).privilege },
    { key: "inherited_from", header: "Inherited from", render: (r) => r.inherited_from ? <SecurableLink type={ancestorType(r.inherited_from)} name={r.inherited_from} /> : "—" },
    { key: "where", header: "Where to revoke", sortable: false, csvValue: () => "", render: (r) => <span className="text-ui-2xs text-muted-foreground">on {r.inherited_from ?? "the ancestor"} (applies to every child)</span> },
  ];

  if (res.loading && !d) return <div className="grid gap-4 xl:grid-cols-3"><SkeletonCard lines={6} /><SkeletonCard className="xl:col-span-2" lines={10} /></div>;
  if (!d) return <Loadable res={res} what="Object access" endpoint="GET /api/security/securables/access">{() => null}</Loadable>;
  const s = d.securable;
  const ep = d.effective_principals ?? { total_estimate: null, groups: [], users_sample: [] };

  return (
    <div className="grid gap-4 xl:grid-cols-3" data-testid="securable-view">
      <div className="space-y-4">
        <Card testId="securable-card" title={<span className="flex items-center gap-2"><Database size={17} /> <span className="break-all">{s.name}</span></span>}
          subtitle={<span className="flex flex-wrap items-center gap-1.5">{s.type}{s.data_sensitivity && <Pill tone="danger">{s.data_sensitivity}</Pill>}<SandboxBadge on={s.is_sandbox} /></span>}>
          <KeyValue columns={1} items={[
            { label: "Owner", value: s.owner ? <span className="font-mono">{s.owner}</span> : null },
            { label: "Owners (incl. ancestors, admins)", value: d.owners?.length ? (
              <ul className="space-y-1" data-testid="securable-owners">{d.owners.map((o, i) => {
                const label = typeof o === "string" ? o : o.name ?? o.owner ?? o.principal_key ?? "";
                const key = typeof o === "string" ? null : o.principal_key ?? null;
                const how = typeof o === "string" ? null : [o.via, o.of].filter(Boolean).join(" · ");
                return <li key={i} className="flex flex-wrap items-center gap-1.5"><Crown size={11} className="text-sev-high" />{key ? <PrincipalLink principalKey={key} label={label} /> : <span className="font-mono">{label}</span>}{how && <span className="text-ui-2xs text-muted-foreground">{how}</span>}</li>;
              })}</ul>
            ) : null },
            { label: "Effective principals (estimate)", value: ep.total_estimate !== null && ep.total_estimate !== undefined ? <span className="num text-ui-lg font-semibold">{ep.total_estimate.toLocaleString()}</span> : <span className="text-muted-foreground">unknown</span>,
              hint: ep.basis ?? "Distinct identities that can use this object through direct, group or inherited grants (account groups not expanded = lower bound)." },
            ...(s.domain === "workspace" && s.object_id ? [{ label: "Object id", value: <span className="font-mono">{s.object_id}</span> }] : []),
          ]} />
        </Card>
        <Card title="Effective principals by group" icon={<Users size={15} />} testId="effective-groups">
          {ep.groups?.length ? (
            <ul className="space-y-1">{ep.groups.map((x, i) => (
              <li key={`${x.group}-${x.privilege}-${i}`} className="flex items-center justify-between gap-2 text-ui-xs">
                <span className="min-w-0"><PrincipalLink principalKey={x.group_key ?? `GROUP:${x.group}`} label={x.group} /> <span className="font-mono text-ui-2xs text-muted-foreground">{x.privilege} · {x.via}</span></span>
                <span className="num font-semibold" title={x.members_basis ?? undefined}>{x.members ?? "unknown"}</span>
              </li>
            ))}</ul>
          ) : <p className="text-ui-xs text-muted-foreground">No group grants.</p>}
          {ep.users_sample?.length ? (
            <div className="mt-3 space-y-1">
              <div className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Sample of users who can use it</div>
              {ep.users_sample.slice(0, 10).map((u) => (
                <div key={`${u.principal_key}-${u.privilege}`} className="space-y-0.5 text-ui-xs"><PrincipalLink principalKey={u.principal_key} label={u.name} /> <span className="font-mono text-ui-2xs">{u.privilege}</span><PermissionPath path={u.path} compact /></div>
              ))}
            </div>
          ) : null}
        </Card>
        {d.privileged_holders?.length ? (
          <Card title="Privileged holders" icon={<Crown size={15} />} testId="privileged-holders">
            <ul className="space-y-1">{d.privileged_holders.map((h, i) => {
              const r = h as Record<string, unknown>;
              return <li key={i} className="flex flex-wrap items-center gap-1.5 text-ui-xs"><PrincipalLink principalKey={String(r.principal_key ?? "")} label={String(r.principal_name ?? r.name ?? r.principal_key ?? "")} /><span className="font-mono text-ui-2xs text-db-lava">{String(r.privilege ?? r.privilege_kind ?? "")}</span><span className="text-ui-2xs text-muted-foreground">{String(r.via ?? r.source ?? "")}</span></li>;
            })}</ul>
          </Card>
        ) : null}
      </div>

      <div className="space-y-4 xl:col-span-2">
        {d.findings?.length ? (
          <Card title="Findings on this object" icon={<ShieldAlert size={15} />} testId="securable-findings">
            <ul className="space-y-1.5">{d.findings.map((f) => (
              <li key={f.finding_id} className="flex flex-wrap items-center gap-2 text-ui-xs"><SeverityBadge severity={f.severity} /><span className="font-mono text-ui-2xs text-muted-foreground">{f.rule_id}</span><Link to={findingRoute(f.finding_id)} className="font-semibold hover:text-primary hover:underline">{f.title}</Link></li>
            ))}</ul>
          </Card>
        ) : null}
        <Card title="Direct grants" subtitle={ws ? "Workspace ACL entries on this object (Permissions API)" : "Granted on this securable itself (inherited_from is null)"} testId="direct-grants">
          <DataTable columns={directCols} rows={d.direct ?? []} rowKey={(r, i) => r.grant_key ?? `${g(r).who}:${g(r).privilege}:${i}`} exportName={`grants-${s.name}`} dense testId="direct-table"
            empty={<p className="p-4 text-center text-ui-xs text-muted-foreground">No direct grants.</p>} />
        </Card>
        {!ws && (
          <Card title="Inherited grants" subtitle="Granted on an ancestor (metastore / catalog / schema) and inherited here — revoke on the ancestor" testId="inherited-grants">
            <DataTable columns={inheritedCols} rows={d.inherited ?? []} rowKey={(r, i) => r.grant_key ?? `${g(r).who}:${g(r).privilege}:${r.inherited_from}:${i}`} exportName={`inherited-${s.name}`} dense testId="inherited-table"
              empty={<p className="p-4 text-center text-ui-xs text-muted-foreground">No inherited grants.</p>} />
          </Card>
        )}
        {d.recent_changes?.length ? (
          <Card title="Recent changes" testId="securable-changes" actions={<Link to={`/security/history?securable=${encodeURIComponent(s.name)}`} className="text-ui-xs font-semibold text-primary hover:underline">Full timeline →</Link>}>
            <ul className="space-y-1">{d.recent_changes.slice(0, 12).map((c, i) => {
              const r = c as Record<string, unknown>;
              const at = String(r.event_time ?? r.detected_at ?? r.at ?? "");
              return (
                <li key={String(r.change_id ?? r.event_id ?? i)} className="flex flex-wrap items-center gap-2 text-ui-xs">
                  <StatusChip status={String(r.change_type ?? r.change_kind ?? "change")} tone={/ADD|GRANT/.test(String(r.change_type ?? r.change_kind)) ? "warning" : "success"} />
                  <span className="font-mono font-semibold">{String(r.privilege ?? r.privileges_added ?? "")}</span>
                  <PrincipalLink principalKey={String(r.principal_key ?? (r.target_principal ? `USER:${r.target_principal}` : ""))} label={String(r.principal_name ?? r.target_principal ?? "")} />
                  <span className="text-muted-foreground">{at ? ago(at) : ""}{r.actor ? ` · by ${String(r.actor)}` : ""}</span>
                </li>
              );
            })}</ul>
          </Card>
        ) : null}
      </div>
    </div>
  );
}
