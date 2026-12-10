// Approval policy per risk (pcc.approval_policy): approvals required, break-glass allowed, self-approval allowed.
// Edit a row, then Save — the change needs a reason and is audited.
import { Save, ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Button, Card, ConfirmModal, EmptyState, ErrorState, SkeletonCard, StatusChip } from "../../components";
import { useApi } from "../../hooks/useApi";
import { ApiError, put } from "../../lib/api";
import { AnySourcePill, itemsOf, unwrapLive } from "./shared";
import { Switch, useToast, writeErrorText } from "./ui";

export interface ApprovalRow { risk: string; approvals_required: number; allow_break_glass: boolean; allow_self: boolean; version?: number }
const RISK_ORDER = ["critical", "high", "medium", "low"];
const TONE = { critical: "danger", high: "danger", medium: "warning", low: "info" } as const;

function same(a: ApprovalRow, b: ApprovalRow) {
  return a.approvals_required === b.approvals_required && a.allow_break_glass === b.allow_break_glass && a.allow_self === b.allow_self;
}

export function ApprovalTab({ canEdit }: { canEdit: boolean }) {
  const res = useApi<unknown>("/admin/approval-policy");
  const toast = useToast();
  const rows = useMemo(() => itemsOf<ApprovalRow>(res.data).filter((r) => r && r.risk)
    .sort((a, b) => RISK_ORDER.indexOf(a.risk) - RISK_ORDER.indexOf(b.risk)), [res.data]);
  const [draft, setDraft] = useState<Record<string, ApprovalRow>>({});
  const [confirm, setConfirm] = useState<ApprovalRow | null>(null);
  useEffect(() => { setDraft(Object.fromEntries(rows.map((r) => [r.risk, { ...r }]))); }, [rows]);

  if (res.loading && !res.data) return <SkeletonCard lines={5} />;
  if (res.error && !res.data) return <ErrorState error={res.error} title="The approval policy could not load" onRetry={res.refresh} />;
  if (!rows.length) return <EmptyState icon={<ShieldCheck size={22} />} title="No approval policy rows" message="The app seeds the default policy (contracts/actions.md) on first start." />;

  const set = (risk: string, patch: Partial<ApprovalRow>) => setDraft((d) => ({ ...d, [risk]: { ...d[risk], ...patch } }));

  return (
    <Card title="Approval policy" icon={<ShieldCheck size={15} />} testId="approval-tab"
      subtitle="Who must approve a remediation request at each risk level. A rollback of an action the same user executed is low risk."
      actions={<AnySourcePill meta={res} live={unwrapLive(res.data).meta} />}>
      <div className="overflow-x-auto">
        <table className="w-full text-ui-sm" aria-label="Approval policy">
          <thead className="border-b border-border text-left text-ui-xs text-muted-foreground">
            <tr>
              <th className="py-2 pr-3 font-semibold">Risk</th>
              <th className="py-2 pr-3 font-semibold">Approvals required</th>
              <th className="py-2 pr-3 font-semibold">Break-glass allowed</th>
              <th className="py-2 pr-3 font-semibold">Self-approval allowed</th>
              <th className="py-2 font-semibold" />
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const d = draft[r.risk] ?? r;
              const changed = !same(d, r);
              return (
                <tr key={r.risk} className="border-b border-border/60" data-testid={`approval-row-${r.risk}`}>
                  <td className="py-2.5 pr-3"><StatusChip status={r.risk} tone={TONE[r.risk as keyof typeof TONE] ?? "neutral"} /></td>
                  <td className="py-2.5 pr-3">
                    <input type="number" min={0} max={3} value={d.approvals_required} disabled={!canEdit} aria-label={`Approvals required for ${r.risk}`}
                      onChange={(e) => set(r.risk, { approvals_required: Math.max(0, Math.min(3, Number(e.target.value) || 0)) })}
                      className="w-20 rounded-lg border border-border bg-card/60 px-2 py-1 font-mono text-ui-sm outline-none focus:border-ring" />
                  </td>
                  <td className="py-2.5 pr-3"><Switch checked={!!d.allow_break_glass} disabled={!canEdit} label={`Break-glass allowed for ${r.risk}`} onChange={(v) => set(r.risk, { allow_break_glass: v })} /></td>
                  <td className="py-2.5 pr-3"><Switch checked={!!d.allow_self} disabled={!canEdit} label={`Self-approval allowed for ${r.risk}`} onChange={(v) => set(r.risk, { allow_self: v })} /></td>
                  <td className="py-2.5 text-right">
                    {canEdit && changed && <Button size="sm" variant="primary" icon={<Save size={13} />} onClick={() => setConfirm(d)} data-testid={`approval-save-${r.risk}`}>Save</Button>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-ui-2xs text-muted-foreground">Break-glass needs a justification of at least 20 characters, is flagged in the audit chain and opens a post-hoc review.</p>
      <ConfirmModal open={!!confirm} onCancel={() => setConfirm(null)} confirmLabel="Save policy" testId="approval-modal"
        title={confirm ? `Change the ${confirm.risk}-risk approval rule?` : ""}
        message={confirm ? `${confirm.approvals_required} approval(s) required · break-glass ${confirm.allow_break_glass ? "allowed" : "not allowed"} · self-approval ${confirm.allow_self ? "allowed" : "not allowed"}.` : null}
        reason={{ minLength: 3 }}
        onConfirm={async (why) => {
          if (!confirm) return;
          try {
            await put(`/admin/approval-policy/${encodeURIComponent(confirm.risk)}`, {
              approvals_required: confirm.approvals_required, allow_break_glass: confirm.allow_break_glass, allow_self: confirm.allow_self, reason: why,
              ...(confirm.version !== undefined ? { version: confirm.version } : {}),
            });
          } catch (err) {
            throw new Error(err instanceof ApiError ? writeErrorText(err) : String(err));
          }
          toast.push({ tone: "success", text: `The ${confirm.risk}-risk approval rule was saved.` });
          setConfirm(null);
          res.refresh();
        }} />
    </Card>
  );
}
