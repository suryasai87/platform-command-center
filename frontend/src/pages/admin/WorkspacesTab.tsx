// Monitored workspaces: the collector reads this list (pcc.monitored_workspace) at the start of each run. The account
// list is counts-only by policy, so an admin types a workspace id; suggestions only ever show this workspace and the
// already-monitored ones (GET /api/admin/workspaces/available).
import { Building2, Plus, Trash2 } from "lucide-react";
import { FormEvent, useMemo, useState } from "react";
import { Button, Card, Column, ConfirmModal, DataTable, ErrorState, StatusChip } from "../../components";
import { useApi } from "../../hooks/useApi";
import { useDebounced } from "../../hooks/useDebounced";
import { ApiError, del, post, withQuery } from "../../lib/api";
import { ago, dateTime } from "../../lib/format";
import { AnySourcePill, itemsOf, unwrapLive } from "./shared";
import { Field, TextInput, useToast, WriteError, writeErrorText } from "./ui";

interface Monitored { workspace_id: string; workspace_name: string | null; added_by: string | null; added_at: string | null; enabled: boolean | null; note: string | null; is_collector_workspace?: boolean }
interface Available { workspace_id: string; workspace_name?: string | null; is_monitored?: boolean; is_collector_workspace?: boolean }

export function WorkspacesTab({ canEdit }: { canEdit: boolean }) {
  const res = useApi<unknown>("/admin/monitored-workspaces");
  const rows = useMemo(() => itemsOf<Monitored>(res.data), [res.data]);
  const toast = useToast();
  const [wsId, setWsId] = useState("");
  const [note, setNote] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [remove, setRemove] = useState<Monitored | null>(null);
  const q = useDebounced(wsId.trim(), 300);
  const avail = useApi<unknown>(canEdit ? withQuery("/admin/workspaces/available", { q }) : null);
  const suggestions = itemsOf<Available>(avail.data).filter((a) => a && a.workspace_id && !rows.some((r) => r.workspace_id === String(a.workspace_id)));
  const idOk = /^\d{6,20}$/.test(wsId.trim());

  const add = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    setError(null);
    if (!idOk) return;
    setBusy(true);
    try {
      await post("/admin/monitored-workspaces", { workspace_id: wsId.trim(), note: note.trim() || null });
      toast.push({ tone: "success", text: `Workspace ${wsId.trim()} added. The next collect run includes it.` });
      setWsId(""); setNote(""); setTouched(false);
      res.refresh();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const columns: Column<Monitored>[] = [
    { key: "workspace_id", header: "Workspace id", mono: true, sortable: true },
    { key: "workspace_name", header: "Name", sortable: true, render: (r) => <span>{r.workspace_name || <span className="text-muted-foreground">—</span>}{r.is_collector_workspace && <span className="ml-1.5"><StatusChip status="collector" tone="info" label="collector's workspace" /></span>}</span> },
    { key: "enabled", header: "Status", render: (r) => <StatusChip status={r.enabled === false ? "paused" : "active"} tone={r.enabled === false ? "neutral" : "success"} /> },
    { key: "added_by", header: "Added by", mono: true },
    { key: "added_at", header: "Added", sortable: true, render: (r) => r.added_at ? <span title={dateTime(r.added_at)}>{ago(r.added_at)}</span> : "—" },
    { key: "note", header: "Note", render: (r) => <span className="text-ui-xs text-muted-foreground">{r.note || "—"}</span> },
    { key: "actions", header: "", align: "right", required: true, render: (r) => canEdit && !r.is_collector_workspace
      ? <Button size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setRemove(r)}>Remove</Button> : null },
  ];

  return (
    <div className="space-y-4" data-testid="workspaces-tab">
      {canEdit && (
        <Card title="Monitor another workspace" icon={<Plus size={15} />}
          subtitle="System-table facts (billing, audit, compute, jobs, query history) cover every monitored workspace. SCIM and workspace ACLs cover only the collector's own workspace — Coverage says so for the others.">
          <form onSubmit={add} className="grid gap-3 md:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)_auto] md:items-start" noValidate data-testid="workspace-form">
            <Field label="Workspace id" error={touched && !idOk ? "A workspace id is 6–20 digits." : undefined}
              hint="The account list is counts-only by policy — type the id.">
              {(id) => <TextInput id={id} name="workspace_id" inputMode="numeric" value={wsId} onChange={(e) => setWsId(e.target.value)} placeholder="<workspace-id>" data-testid="workspace-id" />}
            </Field>
            <Field label="Note (optional)">
              {(id) => <TextInput id={id} name="note" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Why it is monitored" />}
            </Field>
            <div className="md:pt-[22px]"><Button type="submit" variant="primary" icon={<Plus size={14} />} disabled={busy}>{busy ? "Adding…" : "Add"}</Button></div>
            {suggestions.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 text-ui-xs md:col-span-3">
                <span className="text-muted-foreground">Suggestions:</span>
                {suggestions.slice(0, 5).map((s) => (
                  <button key={s.workspace_id} type="button" onClick={() => setWsId(String(s.workspace_id))}
                    className="rounded-full border border-border px-2 py-0.5 font-mono hover:bg-accent">{s.workspace_id}{s.workspace_name ? ` · ${s.workspace_name}` : ""}</button>
                ))}
              </div>
            )}
            {error ? <div className="md:col-span-3"><WriteError error={error} onDismiss={() => setError(null)} /></div> : null}
          </form>
        </Card>
      )}
      <Card title="Monitored workspaces" icon={<Building2 size={15} />} subtitle="Read by the collector at the start of each run (unioned with the job parameter)."
        actions={<AnySourcePill meta={res} live={unwrapLive(res.data).meta} />}>
        {res.error && !res.data ? <ErrorState compact error={res.error} title="Monitored workspaces could not load" onRetry={res.refresh} /> : (
          <DataTable columns={columns} rows={rows} rowKey={(r) => r.workspace_id} loading={res.loading} exportName="monitored-workspaces" filterable={rows.length > 8} />
        )}
      </Card>
      <ConfirmModal open={!!remove} onCancel={() => setRemove(null)} tone="danger" confirmLabel="Stop monitoring" testId="remove-workspace-modal"
        title={remove ? `Stop monitoring workspace ${remove.workspace_id}?` : ""}
        message="Its history stays in the gold tables; the next collect run no longer reads it."
        reason={{ minLength: 3 }}
        onConfirm={async (why) => {
          if (!remove) return;
          try {
            await del(`/admin/monitored-workspaces/${encodeURIComponent(remove.workspace_id)}`, { reason: why });
          } catch (err) {
            throw new Error(err instanceof ApiError ? writeErrorText(err) : String(err));
          }
          toast.push({ tone: "success", text: `Workspace ${remove.workspace_id} is no longer monitored.` });
          setRemove(null);
          res.refresh();
        }} />
    </div>
  );
}
