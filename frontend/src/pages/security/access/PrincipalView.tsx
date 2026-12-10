import { Bot, Crown, KeyRound, ShieldAlert, Split, User, Users } from "lucide-react";
import { ReactNode, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Card, DataTable, FilterChip, KeyValue, PermissionPath, SeverityBadge, SkeletonCard, StatusChip, Tooltip } from "../../../components";
import type { Column } from "../../../components";
import { RemediateButton } from "../../../components/remediation";
import { useApi } from "../../../hooks/useApi";
import { withQuery } from "../../../lib/api";
import { ago, dateTime, humanize, parseJson } from "../../../lib/format";
import type { PermissionStep } from "../../../lib/types";
import { alertRoute, facetsOf, findingRoute, granteeOf, isUnavailable, itemsOf, Loadable, NotYet, principalRoute, SandboxBadge, SecurableLink, TriBool } from "../shared";
import type { AccessRow, ListData, PrincipalProfile } from "../types";

const VIA_TONE: Record<string, "danger" | "warning" | "info" | "violet" | "neutral"> = { direct: "warning", group: "violet", inherited: "neutral", owner: "danger", admin: "danger" };

/** Best-guess UC securable type of an ancestor name (catalog = no dot, schema = one dot). */
export function ancestorType(name: string): string | null {
  const dots = (name.match(/\./g) ?? []).length;
  return dots === 0 ? "CATALOG" : dots === 1 ? "SCHEMA" : dots === 2 ? "TABLE" : null;
}

function steps(path: unknown): PermissionStep[] {
  const p = parseJson<unknown>(path, []);
  return Array.isArray(p) ? (p as PermissionStep[]) : [];
}

/** For non-direct rows: where to revoke (and the governed action that does it, if any). */
export function WhereToRevoke({ row, principalKey }: { row: AccessRow; principalKey: string }) {
  const st = steps(row.path);
  const groupSteps = st.filter((s) => String(s.kind).toLowerCase() === "group");
  const groups = groupSteps.map((s) => s.label);
  const firstGroup = groupSteps[0];
  const implicit = !!firstGroup && /implicit/i.test(String((firstGroup as { detail?: string }).detail ?? ""));
  const holderName = row.holder_name ?? groups[groups.length - 1] ?? null;
  const holderKey = row.holder ?? (holderName ? `GROUP:${holderName}` : null);
  const inheritStep = st.find((s) => String(s.kind).toLowerCase() === "inherit");
  const ancestor = row.inherited_from ?? (inheritStep ? String((inheritStep as { detail?: string }).detail ?? "").replace(/^inherited from\s+/i, "") || null : null);
  const ancestorKind = row.domain === "workspace" ? row.securable_type : ancestor ? ancestorType(ancestor) : null;
  const holderLink = holderKey && holderName ? <Link className="font-semibold text-primary hover:underline" to={principalRoute(holderKey)}>{holderName}</Link> : null;
  let text: ReactNode = null;
  let short: ReactNode = null;
  let action: ReactNode = null;
  if (row.via === "group" && holderName) {
    short = <>revoke on group {holderLink}{implicit ? " (implicit)" : ""}</>;
    text = implicit
      ? <>Granted to {holderName}, which every principal belongs to implicitly — membership cannot be removed; revoke the grant on {holderName} (affects everyone).</>
      : <>Granted to group {holderName}{groups.length > 1 ? <> (nested via {groups.slice(0, -1).join(" → ")})</> : null}. Revoke it on the group grant (affects every member) or remove this principal from {groups[0]}.</>;
    action = implicit || principalKey.startsWith("GROUP:") || !groups.length ? null : (
      <RemediateButton origin_type="manual" action_type="group_member_remove" params={{ group: groups[0], principal_key: principalKey }} label="Remove from group" testId="remove-from-group" />
    );
  } else if (row.via === "inherited" || ancestor) {
    short = <>revoke on ancestor <SecurableLink type={ancestorKind} name={ancestor ?? ""} label={ancestor ?? "parent"} /></>;
    text = <>Inherited from {ancestor ?? "a parent securable"}{holderName && holderKey !== principalKey ? <> (held by {holderName})</> : null} — revoke it on the ancestor (it applies to every child object).</>;
  } else if (row.via === "owner") {
    short = <>ownership — transfer it</>;
    text = <>Ownership — owners hold every privilege. Transfer ownership from the object view.</>;
  } else if (row.via === "admin") {
    short = <>admin role{row.source ? ` (${row.source})` : ""}</>;
    text = <>Admin role{row.source ? <> ({row.source})</> : null}{row.detail ? <> — {row.detail}</> : null}. Standing admin rights are reviewed on Privileged Access (the real admins group is always dry-run).</>;
  } else {
    short = <>see path</>;
    text = <>Not a direct grant — see the permission path.</>;
  }
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-ui-2xs text-muted-foreground" data-testid="where-to-revoke">
      <Tooltip width={340} content={<span data-testid="where-to-revoke-detail">{text}</span>}>
        <span tabIndex={0} className="cursor-help whitespace-nowrap underline decoration-dotted underline-offset-2">{short}</span>
      </Tooltip>
      {action}
    </div>
  );
}

function revokeAction(row: AccessRow, grantee: string): { action_type: string; params: Record<string, unknown> } | null {
  if (row.via !== "direct") return null;
  if (row.domain === "workspace") {
    return { action_type: "ws_acl_remove", params: { object_type: row.securable_type, object_id: row.object_id ?? row.securable, principal: grantee, permission_level: row.privilege } };
  }
  return { action_type: "uc_revoke", params: { securable_type: row.securable_type, securable_full_name: row.securable, principal: grantee, privileges: [row.privilege] } };
}

function TypeIcon({ type }: { type: string }) {
  return type === "GROUP" ? <Users size={18} /> : type === "SERVICE_PRINCIPAL" ? <Bot size={18} /> : <User size={18} />;
}

function Block({ title, icon, children, count }: { title: string; icon?: ReactNode; children: ReactNode; count?: number }) {
  return (
    <div className="space-y-1.5">
      <h3 className="flex items-center gap-1.5 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">{icon}{title}{count !== undefined && <span className="font-mono">({count})</span>}</h3>
      {children}
    </div>
  );
}

export function PrincipalView({ principalKey }: { principalKey: string }) {
  const enc = encodeURIComponent(principalKey);
  const prof = useApi<PrincipalProfile>(`/security/principals/${enc}`);
  const [via, setVia] = useState("");
  const [stype, setStype] = useState("");
  const access = useApi<ListData<AccessRow>>(withQuery(`/security/principals/${enc}/access`, { securable_type: stype, limit: 1000 }));
  const p = prof.data && typeof prof.data === "object" && "principal" in prof.data ? prof.data : null;
  const grantee = granteeOf(principalKey, p?.principal.name);
  const rows = useMemo(() => itemsOf<AccessRow>(access.data).filter((r) => !via || r.via === via), [access.data, via]);
  const facets = facetsOf(access.data);

  const columns: Column<AccessRow>[] = [
    { key: "securable", header: "Securable", required: true, render: (r) => (
      <div className="min-w-[14rem]">
        <SecurableLink type={r.securable_type} name={r.domain === "workspace" ? (r.object_id ?? r.securable) : r.securable} label={r.object_name ?? r.securable} />
        <div className="mt-0.5 flex items-center gap-1.5 text-ui-2xs text-muted-foreground">{r.domain === "workspace" ? "workspace" : "UC"} · {r.securable_type}{r.domain === "workspace" && r.object_id && r.object_id !== r.securable ? <span className="font-mono">· {r.object_id}</span> : null}<SandboxBadge on={r.is_sandbox} /></div>
      </div>
    ) },
    { key: "privilege", header: "Privilege", render: (r) => <span className={`font-mono text-ui-xs font-semibold ${r.is_sensitive ? "text-db-lava" : ""}`}>{r.privilege}</span> },
    { key: "via", header: "Via", render: (r) => <StatusChip status={r.via} tone={VIA_TONE[r.via] ?? "neutral"} /> },
    { key: "path", header: "Permission path", sortable: false, render: (r) => <PermissionPath path={r.path} compact />, csvValue: (r) => steps(r.path).map((s) => `${s.kind}:${s.label}`).join(" > ") },
    { key: "is_sensitive", header: "Sensitive", format: "bool", hidden: true },
    { key: "action", header: "Remediate", sortable: false, required: true, csvValue: () => "", render: (r) => {
      const a = revokeAction(r, grantee);
      return a ? <RemediateButton origin_type="manual" origin_id={r.grant_key ?? r.acl_key ?? null} action_type={a.action_type} params={a.params}
        mode={r.is_sandbox ? "live" : "dry_run"} testId="access-revoke" onChanged={access.refresh} /> : <WhereToRevoke row={r} principalKey={principalKey} />;
    } },
  ];

  if (prof.loading && !p) return <div className="grid gap-4 xl:grid-cols-3"><SkeletonCard lines={8} /><SkeletonCard lines={8} /><SkeletonCard lines={8} /></div>;
  if (prof.error && !p) return <Loadable res={prof} what="Principal profile" endpoint={`GET /api/security/principals/{key}`}>{() => null}</Loadable>;
  if (!p) return null;
  const pr = p.principal;
  const act = p.activity;

  return (
    <div className="space-y-4" data-testid="principal-view">
    <div className="grid gap-4 xl:grid-cols-3">
      <Card testId="principal-profile" title={<span className="flex items-center gap-2"><TypeIcon type={pr.principal_type} />{pr.display_name || pr.name}</span>}
        subtitle={<span className="break-all font-mono">{pr.principal_key}</span>}
        actions={pr.principal_type !== "GROUP" ? (
          <RemediateButton origin_type="manual" action_type="identity_suspend" params={{ principal_key: pr.principal_key }} label="Suspend" variant="danger" testId="suspend-identity" />
        ) : undefined}>
        <div className="space-y-4">
          <KeyValue columns={2} items={[
            { label: "Type", value: humanize(pr.principal_type) },
            { label: "Active", value: <TriBool v={pr.active} /> },
            { label: "Privilege tier", value: pr.privilege_tier ? <StatusChip status={pr.privilege_tier} tone={pr.privilege_tier === "admin" || pr.privilege_tier === "owner" ? "danger" : pr.privilege_tier === "manage" || pr.privilege_tier === "elevated" ? "warning" : "neutral"} /> : null },
            { label: "Risk score", value: pr.risk_score !== null ? <span className="num font-semibold">{pr.risk_score}/100</span> : null },
            { label: "Source", value: pr.source ? <span className="font-mono text-ui-xs">{pr.source}</span> : null },
            { label: "Last activity", value: pr.last_activity_at ? <span title={dateTime(pr.last_activity_at)}>{ago(pr.last_activity_at)}</span> : <span className="text-muted-foreground">none in window</span>,
              hint: pr.dormant_days !== null && pr.dormant_days !== undefined ? <span className={pr.dormant_days >= 30 ? "font-semibold text-warning" : ""}>{pr.dormant_days} days dormant</span> : "never seen in the 90-day window" },
          ]} />
          <Block title="Admin roles" icon={<Crown size={12} />}>
            <div className="grid grid-cols-3 gap-2 text-ui-xs" data-testid="admin-flags">
              <div className="rounded-lg border border-border px-2 py-1.5"><div className="text-ui-2xs text-muted-foreground">Workspace</div><TriBool v={pr.is_workspace_admin} /></div>
              <div className="rounded-lg border border-border px-2 py-1.5"><div className="text-ui-2xs text-muted-foreground">Metastore</div><TriBool v={pr.is_metastore_admin} /></div>
              <Tooltip width={260} content="Account admins need the account-level API (integration required). NULL means unknown, never false.">
                <div tabIndex={0} className="rounded-lg border border-border px-2 py-1.5"><div className="text-ui-2xs text-muted-foreground">Account</div><TriBool v={pr.is_account_admin} unknownHint={pr.is_account_admin == null ? "needs account API" : undefined} /></div>
              </Tooltip>
            </div>
            {p.admin_roles?.length ? (
              <ul className="space-y-1">{p.admin_roles.map((r, i) => <li key={i} className="flex flex-wrap items-center gap-2 text-ui-xs"><StatusChip status={r.kind} tone="danger" /><span className="text-muted-foreground">{r.source}</span><PermissionPath path={r.path} compact /></li>)}</ul>
            ) : null}
          </Block>
        </div>
      </Card>

      <Card testId="principal-membership" title="Membership & capabilities" icon={<Users size={15} />} subtitle="Groups (with nesting), entitlements, SoD capabilities, owned objects, activity">
        <div className="space-y-4">
          <Block title="Groups" icon={<Users size={12} />} count={p.groups?.length ?? 0}>
            {p.groups?.length ? (
              <ul className="space-y-1" data-testid="principal-groups">
                {p.groups.map((g) => {
                  const path = parseJson<unknown>(g.path, []);
                  const chain = Array.isArray(path) ? (path as string[]) : [];
                  return (
                    <li key={g.group_key} className="text-ui-xs">
                      <Link to={principalRoute(g.group_key)} className="font-semibold hover:text-primary hover:underline">{g.group_name}</Link>
                      <span className="ml-1.5 text-ui-2xs text-muted-foreground">{g.depth === 1 ? "direct" : `nested · ${chain.join(" → ")}`}</span>
                    </li>
                  );
                })}
              </ul>
            ) : <p className="text-ui-xs text-muted-foreground">No group memberships (account groups not assigned to the workspace cannot be expanded).</p>}
          </Block>
          <Block title="Entitlements" icon={<KeyRound size={12} />}>
            <div className="flex flex-wrap gap-1.5" data-testid="principal-entitlements">
              {p.entitlements?.length ? p.entitlements.map((e) => (
                <span key={`${e.value}-${e.via}`} className="rounded-md border border-border px-1.5 py-0.5 font-mono text-ui-2xs">{e.value}<span className="text-muted-foreground"> · {e.via ? `via ${e.via}` : "direct"}</span></span>
              )) : <span className="text-ui-xs text-muted-foreground">None.</span>}
            </div>
          </Block>
          <Block title="Capabilities (SoD inputs)" icon={<Split size={12} />}>
            <div className="flex flex-wrap gap-1.5">
              {p.capabilities?.length ? p.capabilities.map((c) => <span key={c.capability} title={c.source ?? undefined} className="rounded-md bg-muted px-1.5 py-0.5 font-mono text-ui-2xs">{c.capability}</span>)
                : <span className="text-ui-xs text-muted-foreground">None.</span>}
            </div>
            {p.sod_violations?.length ? (
              <ul className="mt-1.5 space-y-1" data-testid="principal-sod">{p.sod_violations.map((s) => (
                <li key={s.rule_id} className="flex flex-wrap items-center gap-2 rounded-lg border border-warning/40 bg-warning/8 px-2 py-1 text-ui-xs">
                  <SeverityBadge severity={s.severity} /><span className="font-semibold">{s.rule_name}</span><span className="font-mono text-ui-2xs text-muted-foreground">{s.capability_a} × {s.capability_b}</span>
                </li>
              ))}</ul>
            ) : null}
          </Block>
          <Block title="Owned objects" count={p.owned?.length ?? 0}>
            {p.owned?.length ? <ul className="space-y-0.5">{p.owned.slice(0, 15).map((o) => <li key={`${o.type}:${o.name}`} className="flex items-center gap-1.5 text-ui-xs"><span className="text-ui-2xs text-muted-foreground">{o.type}</span><SecurableLink type={o.type} name={o.object_id ?? o.name} label={o.name} /></li>)}</ul>
              : <p className="text-ui-xs text-muted-foreground">Owns nothing.</p>}
          </Block>
          {act && (
            <Block title="Activity (90-day window)">
              <KeyValue columns={2} items={[
                { label: "Last action", value: act.last_action, mono: true },
                { label: "Events (30 d)", value: act.events_30d?.toLocaleString() },
                { label: "Active days (30 d)", value: act.active_days_30d },
                { label: "Last login", value: act.last_login_at ? ago(act.last_login_at) : null },
              ]} />
            </Block>
          )}
        </div>
      </Card>

      <div className="space-y-4">
        {!(p.findings?.length || p.open_alerts?.length || p.recent_changes?.length) && (
          <Card title="Findings & changes"><p className="text-ui-xs text-muted-foreground">No open findings, alerts or recent privilege changes for this principal.</p></Card>
        )}
        {(p.findings?.length || p.open_alerts?.length) ? (
          <Card title="Findings & open alerts" icon={<ShieldAlert size={15} />} testId="principal-findings">
            <ul className="space-y-1.5">
              {p.open_alerts?.map((a) => (
                <li key={a.alert_id} className="flex flex-wrap items-center gap-2 text-ui-xs"><SeverityBadge severity={a.severity} /><StatusChip status="alert" tone="danger" /><Link to={alertRoute(a.alert_id)} className="font-semibold hover:text-primary hover:underline">{a.title}</Link><span className="text-muted-foreground">{ago(a.detected_at)}</span></li>
              ))}
              {p.findings?.map((f) => (
                <li key={f.finding_id} className="flex flex-wrap items-center gap-2 text-ui-xs"><SeverityBadge severity={f.severity} /><span className="font-mono text-ui-2xs text-muted-foreground">{f.rule_id}</span><Link to={findingRoute(f.finding_id)} className="font-semibold hover:text-primary hover:underline">{f.title}</Link></li>
              ))}
            </ul>
          </Card>
        ) : null}


        {p.recent_changes?.length ? (
          <Card title="Recent privilege changes" testId="principal-changes" actions={<Link to={`/security/history?principal=${encodeURIComponent(principalKey)}`} className="text-ui-xs font-semibold text-primary hover:underline">Full timeline →</Link>}>
            <ul className="space-y-1">
              {p.recent_changes.slice(0, 12).map((c, i) => {
                const r = c as Record<string, unknown>;
                const at = String(r.event_time ?? r.detected_at ?? r.at ?? "");
                return (
                  <li key={String(r.change_id ?? r.event_id ?? i)} className="flex flex-wrap items-center gap-2 text-ui-xs">
                    <StatusChip status={String(r.change_type ?? r.change_kind ?? "change")} tone={/ADD|GRANT/.test(String(r.change_type ?? r.change_kind)) ? "warning" : "success"} />
                    <span className="font-mono font-semibold">{Array.isArray(r.privileges_added) ? (r.privileges_added as string[]).join(", ") : String(r.privilege ?? r.privileges_added ?? "")}</span>
                    {r.securable ? <SecurableLink type={String(r.securable_type ?? "")} name={String(r.securable)} /> : null}
                    <span className="text-muted-foreground">{at ? ago(at) : ""}{r.actor ? ` · by ${String(r.actor)}` : ""}</span>
                  </li>
                );
              })}
            </ul>
          </Card>
        ) : null}
      </div>
    </div>
      <Card title="Effective access" subtitle="Computed at request time from UC grants + group membership (incl. implicit account users / users) + workspace ACLs. Revoke direct grants here; inherited rows say where to revoke." testId="effective-access">
        <div className="mb-2 flex flex-wrap items-center gap-1.5" data-testid="via-facets">
          {["direct", "group", "inherited", "owner", "admin"].map((v) => (
            <FilterChip key={v} active={!via || via === v} onClick={() => setVia(via === v ? "" : v)} count={facets.via?.[v]}>{v}</FilterChip>
          ))}
          <span className="mx-1 h-4 w-px bg-border" />
          {Object.entries(facets.securable_type ?? {}).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([t, n]) => (
            <FilterChip key={t} active={!stype || stype === t} onClick={() => setStype(stype === t ? "" : t)} count={n}>{t.toLowerCase()}</FilterChip>
          ))}
        </div>
        {access.error && isUnavailable(access.error) && !access.data ? <NotYet what="Effective access" endpoint="GET /api/security/principals/{key}/access" /> : (
          <Loadable res={access} what="Effective access">
            {() => <DataTable columns={columns} rows={rows} rowKey={(r, i) => r.grant_key ?? r.acl_key ?? `${r.securable}:${r.privilege}:${r.via}:${i}`} exportName={`access-${grantee}`} dense testId="access-table"
              empty={<p className="p-4 text-center text-ui-xs text-muted-foreground">No effective access{via ? ` via ${via}` : ""}.</p>} />}
          </Loadable>
        )}
      </Card>
    </div>
  );
}

