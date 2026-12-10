// Fast-lane watch list (pcc.watch_item): what the in-app poller diffs every cycle (default 2 min) to raise alerts
// within minutes instead of waiting for the next collect run. Security admins (and platform admins) edit it.
import { Eye, Plus, Trash2 } from "lucide-react";
import { FormEvent, useMemo, useState } from "react";
import { Button, Card, Column, ConfirmModal, DataTable, ErrorState, StatusChip } from "../../components";
import { useApi } from "../../hooks/useApi";
import { ApiError, del, post } from "../../lib/api";
import { ago, dateTime } from "../../lib/format";
import { AnySourcePill, itemsOf, unwrapLive } from "./shared";
import { Field, Select, TextInput, useToast, WriteError, writeErrorText } from "./ui";

interface WatchItem { watch_id: string; kind: string; target_type: string | null; target: string | null; label: string | null; added_by: string | null; added_at: string | null; enabled: boolean | null }

const KINDS: Record<string, { label: string; what: string; targetTypes?: string[]; targetLabel?: string; placeholder?: string; fixed?: { target_type: string; target: string } }> = {
  uc_permissions: { label: "UC permissions on a securable", what: "grants added or removed on a catalog, schema, table…",
    targetTypes: ["CATALOG", "SCHEMA", "TABLE", "VOLUME", "EXTERNAL_LOCATION", "STORAGE_CREDENTIAL", "CONNECTION", "METASTORE"],
    targetLabel: "Full name", placeholder: "main.finance" },
  ws_acl: { label: "Workspace object ACL", what: "permission changes on a warehouse, job, cluster, app…",
    targetTypes: ["sql_warehouse", "job", "cluster", "pipeline", "serving_endpoint", "app", "secret_scope", "cluster_policy", "instance_pool"],
    targetLabel: "Object id", placeholder: "<warehouse-id>" },
  group_members: { label: "Group membership", what: "members added to or removed from a workspace group", targetTypes: ["group"], targetLabel: "Group name", placeholder: "data-engineers" },
  sp_entitlements: { label: "All service-principal entitlements", what: "entitlements granted to any service principal", fixed: { target_type: "service_principals", target: "*" } },
  admins_group: { label: "The admins group", what: "anyone added to or removed from workspace admins", fixed: { target_type: "group", target: "admins" } },
};

export function WatchlistTab({ canEdit, intervalS }: { canEdit: boolean; intervalS?: number | null }) {
  const res = useApi<unknown>("/admin/watchlist");
  const rows = useMemo(() => itemsOf<WatchItem>(res.data), [res.data]);
  const toast = useToast();
  const [kind, setKind] = useState("uc_permissions");
  const [targetType, setTargetType] = useState("CATALOG");
  const [target, setTarget] = useState("");
  const [label, setLabel] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [remove, setRemove] = useState<WatchItem | null>(null);
  const spec = KINDS[kind];
  const needsTarget = !spec.fixed;
  const targetOk = !needsTarget || target.trim().length > 0;

  const add = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    setError(null);
    if (!targetOk) return;
    const body = spec.fixed ? { kind, ...spec.fixed, label: label.trim() || spec.label } : { kind, target_type: targetType, target: target.trim(), label: label.trim() || `${targetType} ${target.trim()}` };
    setBusy(true);
    try {
      await post("/admin/watchlist", body);
      toast.push({ tone: "success", text: `Watching ${body.label}. The fast lane picks it up on its next cycle.` });
      setTarget(""); setLabel(""); setTouched(false);
      res.refresh();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const columns: Column<WatchItem>[] = [
    { key: "label", header: "Watching", sortable: true, render: (r) => <span className="font-semibold">{r.label || r.target || r.kind}</span> },
    { key: "kind", header: "Kind", sortable: true, render: (r) => <span className="text-ui-xs">{KINDS[r.kind]?.label ?? r.kind}</span> },
    { key: "target", header: "Target", mono: true, filterValue: (r) => `${r.target_type ?? ""} ${r.target ?? ""}`, render: (r) => <span className="font-mono text-ui-2xs">{[r.target_type, r.target].filter(Boolean).join(" · ") || "—"}</span> },
    { key: "enabled", header: "Status", render: (r) => <StatusChip status={r.enabled === false ? "paused" : "active"} tone={r.enabled === false ? "neutral" : "success"} /> },
    { key: "added_at", header: "Added", sortable: true, render: (r) => r.added_at ? <span title={dateTime(r.added_at)}>{ago(r.added_at)}{r.added_by ? ` · ${r.added_by}` : ""}</span> : "—" },
    { key: "actions", header: "", align: "right", required: true, render: (r) => canEdit ? <Button size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setRemove(r)}>Remove</Button> : null },
  ];

  return (
    <div className="space-y-4" data-testid="watchlist-tab">
      {canEdit && (
        <Card title="Watch something in the fast lane" icon={<Plus size={15} />}
          subtitle={`The poller diffs every watch item each cycle (${intervalS ? `every ${intervalS} s` : "every 2 min by default"}) and raises an alert when a sensitive change appears.`}>
          <form onSubmit={add} className="grid gap-3 md:grid-cols-4 md:items-start" noValidate data-testid="watch-form">
            <Field label="Kind" hint={spec.what}>
              {(id) => (
                <Select id={id} value={kind} onChange={(e) => { const k = e.target.value; setKind(k); setTargetType(KINDS[k].targetTypes?.[0] ?? ""); }} data-testid="watch-kind">
                  {Object.entries(KINDS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
                </Select>
              )}
            </Field>
            {needsTarget ? (
              <>
                <Field label="Target type">
                  {(id) => <Select id={id} value={targetType} onChange={(e) => setTargetType(e.target.value)}>{spec.targetTypes!.map((t) => <option key={t} value={t}>{t}</option>)}</Select>}
                </Field>
                <Field label={spec.targetLabel ?? "Target"} error={touched && !targetOk ? "Say what to watch." : undefined}>
                  {(id) => <TextInput id={id} value={target} onChange={(e) => setTarget(e.target.value)} placeholder={spec.placeholder} data-testid="watch-target" />}
                </Field>
              </>
            ) : (
              <p className="self-center text-ui-xs text-muted-foreground md:col-span-2">Watches <span className="font-mono">{spec.fixed!.target_type} · {spec.fixed!.target}</span> — no target needed.</p>
            )}
            <Field label="Label (optional)">
              {(id) => <TextInput id={id} value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Shown on alerts" />}
            </Field>
            <div className="md:col-span-4"><Button type="submit" variant="primary" icon={<Eye size={14} />} disabled={busy} data-testid="watch-submit">{busy ? "Adding…" : "Add to watch list"}</Button></div>
            {error ? <div className="md:col-span-4"><WriteError error={error} onDismiss={() => setError(null)} /></div> : null}
          </form>
        </Card>
      )}
      <Card title="Watch list" icon={<Eye size={15} />} subtitle="Seeded with the admins group, all service-principal entitlements, every sandbox object and the monitored catalogs."
        actions={<AnySourcePill meta={res} live={unwrapLive(res.data).meta} />}>
        {res.error && !res.data ? <ErrorState compact error={res.error} title="The watch list could not load" onRetry={res.refresh} /> : (
          <DataTable columns={columns} rows={rows} rowKey={(r) => r.watch_id} loading={res.loading} exportName="watch-list" />
        )}
      </Card>
      <ConfirmModal open={!!remove} onCancel={() => setRemove(null)} tone="danger" confirmLabel="Stop watching" testId="remove-watch-modal"
        title={remove ? `Stop watching ${remove.label || remove.target || remove.kind}?` : ""}
        message="Changes to it will then only be caught by the audit job (30 min) and the collect run (4 h)."
        reason={{ minLength: 3 }}
        onConfirm={async (why) => {
          if (!remove) return;
          try {
            await del(`/admin/watchlist/${encodeURIComponent(remove.watch_id)}`, { reason: why });
          } catch (err) {
            throw new Error(err instanceof ApiError ? writeErrorText(err) : String(err));
          }
          toast.push({ tone: "success", text: `Stopped watching ${remove.label || remove.target || remove.kind}.` });
          setRemove(null);
          res.refresh();
        }} />
    </div>
  );
}
