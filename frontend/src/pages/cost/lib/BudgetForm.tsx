// Create / edit a budget ([fin]). Client-side validation mirrors the server's 400s; a 409 (someone else changed the
// budget — optimistic `version` check) shows a reload prompt instead of overwriting their change.
import { AlertTriangle, RefreshCw } from "lucide-react";
import { FormEvent, useEffect, useMemo, useState } from "react";
import { Button, Modal } from "../../../components";
import { ApiError, errorMessage, post, put } from "../../../lib/api";
import type { Budget, BudgetScope } from "./costTypes";

export const SCOPE_TYPES: { value: BudgetScope; label: string; hint: string }[] = [
  { value: "account", label: "Whole estate", hint: "All monitored workspaces" },
  { value: "workspace", label: "Workspace", hint: "Workspace id" },
  { value: "business_unit", label: "Business unit", hint: "Tag or workspace mapping" },
  { value: "team", label: "Team", hint: "Tag value" },
  { value: "product", label: "Product", hint: "billing_origin_product, e.g. SQL" },
  { value: "tag", label: "Tag", hint: "key=value" },
];

export interface BudgetDraft { name: string; scope_type: BudgetScope; scope_value: string; amount: string; thresholds: string; owner_email: string }

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function parseThresholds(s: string): number[] | null {
  const parts = s.split(/[\s,;]+/).map((x) => x.trim().replace(/%$/, "")).filter(Boolean);
  if (!parts.length) return null;
  const nums = parts.map(Number);
  if (nums.some((n) => !Number.isInteger(n) || n < 1 || n > 200)) return null;
  return [...new Set(nums)].sort((a, b) => a - b);
}

/** Field → message for an invalid draft (empty object = valid). */
export function validateBudget(d: BudgetDraft): Partial<Record<keyof BudgetDraft, string>> {
  const e: Partial<Record<keyof BudgetDraft, string>> = {};
  if (!d.name.trim()) e.name = "Give the budget a name.";
  else if (d.name.trim().length > 80) e.name = "80 characters at most.";
  if (d.scope_type !== "account" && !d.scope_value.trim()) e.scope_value = "Which workspace / unit / product does it cover?";
  if (d.scope_type === "tag" && d.scope_value.trim() && !/^[^=\s]+=.+$/.test(d.scope_value.trim())) e.scope_value = "Use key=value, e.g. cost_center=CC-4100.";
  const amount = Number(d.amount);
  if (!d.amount.trim() || !Number.isFinite(amount) || amount <= 0) e.amount = "Enter a monthly amount above $0.";
  else if (amount > 1e9) e.amount = "That is more than $1B a month — check the amount.";
  const th = parseThresholds(d.thresholds);
  if (!th) e.thresholds = "Whole percentages between 1 and 200, e.g. 50, 80, 100.";
  else if (th.length > 6) e.thresholds = "At most 6 thresholds.";
  if (d.owner_email.trim() && !EMAIL.test(d.owner_email.trim())) e.owner_email = "Not an email address.";
  return e;
}

export function draftOf(b: Budget | null): BudgetDraft {
  return {
    name: b?.name ?? "",
    scope_type: ((b?.scope_type as BudgetScope) ?? "account"),
    scope_value: b?.scope_value ?? "",
    amount: b ? String(b.amount_usd) : "",
    thresholds: (b?.thresholds?.length ? b.thresholds : [50, 80, 100]).join(", "),
    owner_email: b?.owner_email ?? "",
  };
}

export function BudgetForm({ open, budget, onClose, onSaved, onReload, suggestions }: {
  open: boolean;
  /** null = create */
  budget: Budget | null;
  onClose: () => void;
  onSaved: (b: Budget) => void;
  /** reload the list after a 409 */
  onReload: () => void;
  suggestions: Partial<Record<BudgetScope, string[]>>;
}) {
  const [d, setD] = useState<BudgetDraft>(draftOf(budget));
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [conflict, setConflict] = useState<string | null>(null);
  useEffect(() => { if (open) { setD(draftOf(budget)); setTouched(false); setError(null); setConflict(null); setBusy(false); } }, [open, budget]);
  const errors = useMemo(() => validateBudget(d), [d]);
  const valid = Object.keys(errors).length === 0;
  const set = (k: keyof BudgetDraft) => (v: string) => setD((x) => ({ ...x, [k]: v }));
  const show = (k: keyof BudgetDraft) => (touched ? errors[k] : undefined);
  const editing = !!budget;
  const opts = suggestions[d.scope_type] ?? [];

  const submit = async (e?: FormEvent) => {
    e?.preventDefault();
    setTouched(true);
    if (!valid || busy) return;
    setBusy(true); setError(null); setConflict(null);
    const body = {
      name: d.name.trim(), scope_type: d.scope_type, scope_value: d.scope_type === "account" ? null : d.scope_value.trim(), period: "month",
      amount_usd: Number(d.amount), thresholds: parseThresholds(d.thresholds), owner_email: d.owner_email.trim() || null,
    };
    try {
      const saved = editing
        ? await put<Budget>(`/cost/budgets/${encodeURIComponent(budget!.budget_id)}`, { ...body, version: budget!.version ?? null })
        : await post<Budget>("/cost/budgets", body);
      onSaved(saved);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) setConflict(err.detail || "This budget changed since you opened it.");
      else setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const field = "w-full rounded-lg border bg-card/60 px-3 py-2 text-ui-sm outline-none focus:border-ring";
  const cls = (k: keyof BudgetDraft) => `${field} ${show(k) ? "border-destructive" : "border-border"}`;
  const Err = ({ k }: { k: keyof BudgetDraft }) => (show(k) ? <span className="text-ui-2xs text-destructive" data-testid={`err-${k}`}>{show(k)}</span> : null);

  return (
    <Modal open={open} onClose={busy ? () => {} : onClose} title={editing ? `Edit budget — ${budget!.name}` : "New budget"} width={560} testId="budget-form" dismissable={!busy}
      footer={<>
        <Button onClick={onClose} disabled={busy}>Cancel</Button>
        <Button variant="primary" onClick={() => void submit()} disabled={busy || (touched && !valid) || !!conflict} data-testid="budget-save">
          {busy ? "Saving…" : editing ? "Save changes" : "Create budget"}
        </Button>
      </>}>
      <form className="space-y-3" onSubmit={submit} noValidate>
        <label className="block space-y-1">
          <span className="text-ui-xs font-semibold">Name</span>
          <input name="name" value={d.name} onChange={(e) => set("name")(e.target.value)} className={cls("name")} placeholder="e.g. ML platform — monthly" data-testid="budget-name" aria-invalid={!!show("name")} />
          <Err k="name" />
        </label>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block space-y-1">
            <span className="text-ui-xs font-semibold">Scope</span>
            <select name="scope_type" value={d.scope_type} onChange={(e) => setD((x) => ({ ...x, scope_type: e.target.value as BudgetScope, scope_value: "" }))}
              className={cls("scope_type")} data-testid="budget-scope-type">
              {SCOPE_TYPES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
            </select>
          </label>
          <label className="block space-y-1">
            <span className="text-ui-xs font-semibold">{d.scope_type === "account" ? "Covers" : SCOPE_TYPES.find((s) => s.value === d.scope_type)?.hint}</span>
            {d.scope_type === "account" ? (
              <input disabled value="every monitored workspace" className={`${field} border-border opacity-70`} aria-label="Scope value" />
            ) : (
              <>
                <input name="scope_value" list="budget-scope-values" value={d.scope_value} onChange={(e) => set("scope_value")(e.target.value)} className={cls("scope_value")}
                  data-testid="budget-scope-value" aria-invalid={!!show("scope_value")} autoComplete="off" />
                <datalist id="budget-scope-values">{opts.map((o) => <option key={o} value={o} />)}</datalist>
              </>
            )}
            <Err k="scope_value" />
          </label>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block space-y-1">
            <span className="text-ui-xs font-semibold">Monthly amount (USD, billed)</span>
            <input name="amount" inputMode="decimal" value={d.amount} onChange={(e) => set("amount")(e.target.value)} className={`${cls("amount")} font-mono`} placeholder="25000"
              data-testid="budget-amount" aria-invalid={!!show("amount")} />
            <Err k="amount" />
          </label>
          <label className="block space-y-1">
            <span className="text-ui-xs font-semibold">Alert thresholds (% of amount)</span>
            <input name="thresholds" value={d.thresholds} onChange={(e) => set("thresholds")(e.target.value)} className={`${cls("thresholds")} font-mono`}
              data-testid="budget-thresholds" aria-invalid={!!show("thresholds")} />
            <Err k="thresholds" />
          </label>
        </div>
        <label className="block space-y-1">
          <span className="text-ui-xs font-semibold">Owner email <span className="font-normal text-muted-foreground">(optional — notified on threshold crossings)</span></span>
          <input name="owner_email" type="email" value={d.owner_email} onChange={(e) => set("owner_email")(e.target.value)} className={cls("owner_email")} data-testid="budget-owner" aria-invalid={!!show("owner_email")} />
          <Err k="owner_email" />
        </label>
        <p className="text-ui-2xs text-muted-foreground">Budgets compare month-to-date <b>billed</b> cost with the amount; the projected month end is an <b>estimate</b> from the collector's forecast. Every change is written to the audit trail.</p>
        {conflict && (
          <div role="alert" data-testid="budget-conflict" className="flex flex-wrap items-start gap-2 rounded-lg border border-warning/45 bg-warning/10 px-3 py-2 text-ui-xs">
            <AlertTriangle size={14} className="mt-px shrink-0 text-warning" />
            <span className="flex-1"><b>Someone else changed this budget.</b> {conflict} Reload to see the latest version, then re-apply your edit — nothing was overwritten.</span>
            <Button size="sm" icon={<RefreshCw size={12} />} onClick={() => { onReload(); onClose(); }} data-testid="budget-reload">Reload</Button>
          </div>
        )}
        {error && (
          <div role="alert" data-testid="budget-error" className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/8 px-3 py-2 text-ui-xs text-destructive">
            <AlertTriangle size={14} className="mt-px shrink-0" /> {error}
          </div>
        )}
        <button type="submit" className="hidden" aria-hidden="true" tabIndex={-1} />
      </form>
    </Modal>
  );
}
