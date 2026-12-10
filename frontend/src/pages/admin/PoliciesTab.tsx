// Policies (pcc.policy): one JSON-aware editor per key — live validation, Format / Reset, a type check against the
// stored value, a required reason, and optimistic concurrency: the save sends the version it was loaded at and a 409
// says someone else changed it (reload, then re-apply).
import { Braces, RefreshCw, RotateCcw, Save, SlidersHorizontal } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Button, Card, EmptyState, ErrorState, SkeletonCard } from "../../components";
import { useApi } from "../../hooks/useApi";
import { put } from "../../lib/api";
import { AnySourcePill, itemsOf, unwrapLive } from "./shared";
import { ByLine, isConflict, TextInput, useToast, WriteError } from "./ui";

export interface PolicyRow { key: string; value: unknown; updated_by: string | null; updated_at: string | null; version: number }

export const POLICY_INFO: Record<string, string> = {
  sensitive_privileges: "Privileges that count as sensitive (findings, alerts, permission diffs).",
  broad_grantees: "Grantees treated as everyone (e.g. account users, users) for exposure rules.",
  dormant_days: "Days without activity before a privileged identity counts as dormant.",
  max_workspace_admins: "Workspace-admin count above which admin sprawl is flagged.",
  alert_rules: "Which privilege events and diffs raise alerts, at which severity.",
  cost_alert_thresholds: "Anomaly severity and budget thresholds that raise cost alerts.",
  fast_lane_interval_s: "Seconds between fast-lane poller cycles (default 120).",
};

const kindOf = (v: unknown) => (v === null ? "null" : Array.isArray(v) ? "array" : typeof v);
const pretty = (v: unknown) => JSON.stringify(v, null, 2);

function parse(text: string): { ok: true; value: unknown } | { ok: false; message: string } {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : "Invalid JSON" };
  }
}

export function PolicyEditor({ row, canEdit, onSaved, onReload }: { row: PolicyRow; canEdit: boolean; onSaved: () => void; onReload: () => void }) {
  const toast = useToast();
  const original = useMemo(() => pretty(row.value), [row.value]);
  const [text, setText] = useState(original);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { setText(original); setError(null); }, [original, row.version]);

  const parsed = parse(text);
  const dirty = text !== original;
  const kindChanged = parsed.ok && kindOf(parsed.value) !== kindOf(row.value);
  const reasonOk = reason.trim().length >= 3;

  const save = async () => {
    if (!parsed.ok || !reasonOk) return;
    setBusy(true);
    setError(null);
    try {
      await put(`/admin/policy/${encodeURIComponent(row.key)}`, { value: parsed.value, version: row.version, reason: reason.trim() });
      toast.push({ tone: "success", text: `Policy ${row.key} saved (was version ${row.version}).` });
      setReason("");
      onSaved();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card testId={`policy-${row.key}`}
      title={<span className="flex items-center gap-2"><span className="font-mono">{row.key}</span><span className="rounded bg-muted px-1.5 py-px font-mono text-ui-2xs font-normal text-muted-foreground">{kindOf(row.value)}</span></span>}
      subtitle={<>{POLICY_INFO[row.key] ?? "Admin-editable policy value (JSON)."} <span className="font-mono">v{row.version}</span> <ByLine by={row.updated_by} at={row.updated_at} /></>}>
      <textarea aria-label={`Value of ${row.key}`} spellCheck={false} value={text} readOnly={!canEdit} onChange={(e) => setText(e.target.value)}
        rows={Math.min(14, Math.max(2, text.split("\n").length))} data-testid={`policy-editor-${row.key}`}
        className={`w-full rounded-lg border bg-muted/40 px-3 py-2 font-mono text-ui-xs leading-relaxed outline-none focus:border-ring ${parsed.ok ? "border-border" : "border-destructive/60"}`} />
      <div className="mt-1.5 flex flex-wrap items-center gap-2 text-ui-2xs">
        {parsed.ok ? <span className="text-success">Valid JSON</span> : <span className="font-semibold text-destructive" data-testid={`policy-invalid-${row.key}`}>Invalid JSON: {parsed.message}</span>}
        {kindChanged && <span className="text-warning">Type changes from {kindOf(row.value)} to {kindOf((parsed as { value: unknown }).value)} — check the consumers expect it.</span>}
      </div>
      {canEdit && (
        <div className="mt-2.5 flex flex-wrap items-center gap-2">
          <Button size="sm" icon={<Braces size={13} />} disabled={!parsed.ok} onClick={() => parsed.ok && setText(pretty(parsed.value))}>Format</Button>
          <Button size="sm" variant="ghost" icon={<RotateCcw size={13} />} disabled={!dirty} onClick={() => { setText(original); setError(null); }}>Reset</Button>
          {dirty && (
            <>
              <TextInput aria-label={`Reason for changing ${row.key}`} placeholder="Reason (required, audited)" value={reason} onChange={(e) => setReason(e.target.value)}
                className="!w-auto min-w-[16rem] flex-1 !py-1 !text-ui-xs" data-testid={`policy-reason-${row.key}`} />
              <Button size="sm" variant="primary" icon={<Save size={13} />} disabled={!parsed.ok || !reasonOk || busy} onClick={() => void save()} data-testid={`policy-save-${row.key}`}>
                {busy ? "Saving…" : "Save"}
              </Button>
            </>
          )}
        </div>
      )}
      {error ? (
        <div className="mt-2.5">
          <WriteError error={error} onDismiss={() => setError(null)} testId={`policy-error-${row.key}`}>
            {isConflict(error) && (
              <Button size="sm" icon={<RefreshCw size={12} />} onClick={onReload} data-testid={`policy-reload-${row.key}`}>Load the latest version (your edit is discarded)</Button>
            )}
          </WriteError>
        </div>
      ) : null}
    </Card>
  );
}

export function PoliciesTab({ canEdit }: { canEdit: boolean }) {
  const res = useApi<unknown>("/admin/policy");
  const rows = useMemo(() => itemsOf<PolicyRow>(res.data).filter((r) => r && typeof r.key === "string").sort((a, b) => a.key.localeCompare(b.key)), [res.data]);
  if (res.loading && !res.data) return <div className="grid gap-3 lg:grid-cols-2"><SkeletonCard /><SkeletonCard /></div>;
  if (res.error && !res.data) return <ErrorState error={res.error} title="Policies could not load" onRetry={res.refresh} />;
  if (!rows.length) return <EmptyState icon={<SlidersHorizontal size={22} />} title="No policies yet" message="The app seeds its default policies on first start." />;
  return (
    <div className="space-y-3" data-testid="policies-tab">
      <div className="flex items-center justify-between gap-2 text-ui-xs text-muted-foreground">
        <span>Each save sends the version it was loaded at; a newer version on the server is a conflict, never a silent overwrite.</span>
        <AnySourcePill meta={res} live={unwrapLive(res.data).meta} />
      </div>
      <div className="grid gap-3 xl:grid-cols-2">
        {rows.map((r) => <PolicyEditor key={r.key} row={r} canEdit={canEdit} onSaved={res.refresh} onReload={res.refresh} />)}
      </div>
    </div>
  );
}
