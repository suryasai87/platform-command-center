import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Button, Modal } from "../../../components";
import { errorMessage, post } from "../../../lib/api";
import { useSecWrite } from "../shared";
import type { Campaign } from "../types";

export interface CampaignScope {
  securable_prefix?: string;
  privilege_tier?: string;
  principal_type?: string;
  sensitive_only?: boolean;
  privileged_only?: boolean;
  /** explicit principals (bulk "certify these" from Privileged Access) */
  principal_keys?: string[];
}

const in14d = () => new Date(Date.now() + 14 * 86400_000).toISOString().slice(0, 10);

/** Scope builder → POST /api/certifications (draft campaign; items are materialised server-side from serving tables). */
export function CreateCampaignModal({ open, onClose, preset, defaultName, onCreated }: {
  open: boolean;
  onClose: () => void;
  preset?: CampaignScope;
  defaultName?: string;
  onCreated?: (c: Campaign) => void;
}) {
  const navigate = useNavigate();
  const blocker = useSecWrite();
  const [name, setName] = useState("");
  const [due, setDue] = useState(in14d());
  const [reviewer, setReviewer] = useState("");
  const [scope, setScope] = useState<CampaignScope>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const presetKey = JSON.stringify(preset ?? {});
  useEffect(() => {
    if (!open) return;
    setName(defaultName ?? `Access review — ${new Date().toISOString().slice(0, 10)}`);
    setDue(in14d()); setReviewer(""); setError(null); setBusy(false);
    setScope(JSON.parse(presetKey) as CampaignScope);
  }, [open, presetKey, defaultName]);

  const set = <K extends keyof CampaignScope>(k: K, v: CampaignScope[K]) => setScope((s) => ({ ...s, [k]: v }));
  const keys = scope.principal_keys ?? [];
  const hasScope = !!(scope.securable_prefix || scope.privilege_tier || scope.principal_type || scope.sensitive_only || scope.privileged_only || keys.length);
  const ready = name.trim().length >= 3 && !!due && hasScope && !busy && !blocker;

  const submit = async () => {
    if (!ready) return;
    setBusy(true); setError(null);
    const s: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(scope)) if (v !== undefined && v !== "" && v !== false && !(Array.isArray(v) && !v.length)) s[k] = v;
    try {
      const c = await post<Campaign>("/certifications", { name: name.trim(), scope: s, due_at: new Date(`${due}T23:59:59Z`).toISOString(), reviewer: reviewer.trim() || undefined });
      onCreated?.(c);
      onClose();
      if (c?.campaign_id) navigate(`/security/certifications/${encodeURIComponent(c.campaign_id)}`);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const input = "h-9 w-full rounded-lg border border-border bg-card/60 px-2.5 text-ui-sm outline-none focus:border-ring";
  return (
    <Modal open={open} onClose={busy ? () => {} : onClose} width={600} testId="create-campaign-modal" title="New access certification campaign"
      footer={<>
        {blocker && <span className="mr-auto text-ui-2xs text-muted-foreground">{blocker}</span>}
        <Button onClick={onClose} disabled={busy}>Cancel</Button>
        <Button variant="primary" onClick={submit} disabled={!ready} data-testid="create-campaign-submit">{busy ? "Creating…" : "Create draft campaign"}</Button>
      </>}>
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        <p className="text-ui-xs text-muted-foreground">The campaign starts as a draft: the server materialises one item per (principal, securable, privilege) in scope. Activate it to start reviewing; a <b>revoke</b> decision creates a governed remediation request — nothing changes until that request is approved and executed.</p>
        <label className="block space-y-1"><span className="text-ui-xs font-semibold">Name</span><input name="campaign-name" className={input} value={name} onChange={(e) => setName(e.target.value)} data-testid="campaign-name" /></label>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block space-y-1"><span className="text-ui-xs font-semibold">Due</span><input type="date" name="campaign-due" className={input} value={due} onChange={(e) => setDue(e.target.value)} /></label>
          <label className="block space-y-1"><span className="text-ui-xs font-semibold">Reviewer (optional email)</span><input type="email" name="campaign-reviewer" className={input} value={reviewer} onChange={(e) => setReviewer(e.target.value)} placeholder="defaults to the security queue" /></label>
        </div>
        <fieldset className="space-y-2 rounded-lg border border-border p-3" data-testid="scope-builder">
          <legend className="px-1 text-ui-xs font-semibold">Scope</legend>
          {keys.length > 0 && (
            <div className="rounded-lg bg-muted/40 px-2.5 py-1.5 text-ui-xs" data-testid="scope-principals">
              <b>{keys.length}</b> selected principal{keys.length === 1 ? "" : "s"}: <span className="font-mono text-ui-2xs">{keys.slice(0, 4).join(", ")}{keys.length > 4 ? ` … +${keys.length - 4}` : ""}</span>
              <button type="button" className="ml-2 text-primary hover:underline" onClick={() => set("principal_keys", [])}>clear</button>
            </div>
          )}
          <label className="block space-y-1"><span className="text-ui-xs font-semibold">Securable prefix</span>
            <input name="securable-prefix" className={`${input} font-mono`} value={scope.securable_prefix ?? ""} onChange={(e) => set("securable_prefix", e.target.value)} placeholder="e.g. demo_catalog.claims" /></label>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block space-y-1"><span className="text-ui-xs font-semibold">Privilege tier</span>
              <select name="privilege-tier" className={input} value={scope.privilege_tier ?? ""} onChange={(e) => set("privilege_tier", e.target.value)}>
                <option value="">any</option>{["admin", "owner", "manage", "elevated", "standard"].map((t) => <option key={t} value={t}>{t}</option>)}
              </select></label>
            <label className="block space-y-1"><span className="text-ui-xs font-semibold">Principal type</span>
              <select name="principal-type" className={input} value={scope.principal_type ?? ""} onChange={(e) => set("principal_type", e.target.value)}>
                <option value="">any</option><option value="USER">users</option><option value="GROUP">groups</option><option value="SERVICE_PRINCIPAL">service principals</option>
              </select></label>
          </div>
          <div className="flex flex-wrap gap-4 text-ui-xs">
            <label className="flex items-center gap-1.5"><input type="checkbox" name="sensitive-only" checked={!!scope.sensitive_only} onChange={(e) => set("sensitive_only", e.target.checked)} /> sensitive privileges only</label>
            <label className="flex items-center gap-1.5"><input type="checkbox" name="privileged-only" checked={!!scope.privileged_only} onChange={(e) => set("privileged_only", e.target.checked)} /> privileged identities only</label>
          </div>
          {!hasScope && <p className="text-ui-2xs text-warning">Choose at least one scope criterion — an unscoped campaign would cover every grant in the estate.</p>}
        </fieldset>
        {error && <div role="alert" className="rounded-lg border border-destructive/40 bg-destructive/8 px-3 py-2 text-ui-xs text-destructive" data-testid="create-campaign-error">{error}</div>}
      </form>
    </Modal>
  );
}
