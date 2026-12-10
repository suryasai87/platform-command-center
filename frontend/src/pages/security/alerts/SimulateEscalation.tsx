import { motion } from "framer-motion";
import { AlertTriangle, CheckCircle2, FlaskConical, Siren } from "lucide-react";
import { useEffect, useState } from "react";
import { Button, Modal, Tooltip } from "../../../components";
import { useMe } from "../../../context/Me";
import { errorMessage, post } from "../../../lib/api";

export const SCENARIOS = [
  { id: "uc_manage_grant", label: "MANAGE on the PII demo table", detail: "App SP grants MANAGE on platform_cc_sandbox.patients_pii_demo to pcc-sandbox-contractor-bot (a real Unity Catalog change)." },
  { id: "uc_all_privileges_grant", label: "ALL PRIVILEGES on the PII demo table", detail: "App SP grants ALL_PRIVILEGES on platform_cc_sandbox.patients_pii_demo to pcc-sandbox-contractor-bot." },
  { id: "warehouse_acl_manage", label: "CAN_MANAGE on the sandbox warehouse", detail: "App SP gives pcc-sandbox-contractor-bot CAN_MANAGE on platform-command-center-sandbox-wh." },
  { id: "sp_entitlement_cluster_create", label: "allow-cluster-create to a sandbox SP", detail: "The privileged executor job adds the allow-cluster-create entitlement to a sandbox service principal." },
] as const;

const LOOP = [
  "You click Simulate — the app's service principal makes ONE real privilege change on a sandbox ledger object (audited by Unity Catalog).",
  "The fast-lane poller (≤ 2 min) sees the grant diff and raises a critical alert; actor shows “pending audit correlation” until the audit job fills it from system.access.audit.",
  "Open the alert → Revoke → a critical request → a second approver (or break-glass) → execute/preview + typed confirm → executes LIVE through the app SP.",
  "The poller confirms the grant is gone and the alert becomes remediated with evidence; Roll back (re-grant) is offered as its own governed request.",
];

interface SimResult { change?: unknown; executed_by?: string; expected_alert_within_s?: number }

/** Admin-only: start the sandbox demo loop. Disabled (with the reason) when the deployment runs in dry_run mode. */
export function SimulateEscalation({ onStarted }: { onStarted?: () => void }) {
  const { me, can } = useMe();
  const [open, setOpen] = useState(false);
  const [scenario, setScenario] = useState<string>(SCENARIOS[0].id);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SimResult | null>(null);
  const [left, setLeft] = useState<number | null>(null);
  useEffect(() => {
    if (left === null || left <= 0) return;
    const id = setTimeout(() => setLeft((s) => (s === null ? null : s - 1)), 1000);
    return () => clearTimeout(id);
  }, [left]);

  if (!can("security_admin")) return null;
  const dry = me?.execution_mode === "dry_run";
  const reason = dry ? "Execution mode is dry_run — the simulation makes a real change on a sandbox object, so it is disabled. Set PCC_EXECUTION_MODE=sandbox_live to enable it."
    : me?.kiosk ? "Read-only kiosk deployment — the simulation is disabled." : null;

  const run = async () => {
    setBusy(true); setError(null); setResult(null);
    try {
      const r = await post<SimResult>("/alerts/simulate", { scenario });
      setResult(r ?? {});
      setLeft(typeof r?.expected_alert_within_s === "number" ? r.expected_alert_within_s : 120);
      onStarted?.();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const button = (
    <Button variant="cta" size="sm" icon={<Siren size={13} />} disabled={!!reason} onClick={() => { setOpen(true); setError(null); setResult(null); }} data-testid="simulate-open"
      aria-describedby={reason ? "simulate-disabled-reason" : undefined}>
      Simulate privilege escalation (sandbox)
    </Button>
  );

  return (
    <>
      {reason ? (
        <Tooltip width={340} side="bottom" content={<span id="simulate-disabled-reason" data-testid="simulate-disabled-reason">{reason}</span>}>
          <span tabIndex={0} className="inline-flex">{button}</span>
        </Tooltip>
      ) : button}
      <Modal open={open} onClose={busy ? () => {} : () => setOpen(false)} width={640} testId="simulate-modal" dismissable={!busy}
        title={<span className="flex items-center gap-2"><FlaskConical size={17} className="text-db-teal" /> Simulate privilege escalation — sandbox only</span>}
        footer={<>
          <Button onClick={() => setOpen(false)} disabled={busy}>{result ? "Close" : "Cancel"}</Button>
          {!result && <Button variant="danger" onClick={run} disabled={busy || !!reason} data-testid="simulate-run">{busy ? "Granting…" : "Make the sandbox change"}</Button>}
        </>}>
        <div className="space-y-3">
          <fieldset className="space-y-1.5">
            <legend className="mb-1 text-ui-xs font-semibold">Scenario</legend>
            {SCENARIOS.map((s) => (
              <label key={s.id} className={`flex cursor-pointer items-start gap-2.5 rounded-lg border px-3 py-2 ${scenario === s.id ? "border-primary/60 bg-primary/8" : "border-border hover:bg-accent"}`}>
                <input type="radio" name="scenario" value={s.id} checked={scenario === s.id} onChange={() => setScenario(s.id)} className="mt-1" disabled={busy || !!result} />
                <span><span className="block text-ui-sm font-semibold">{s.label}</span><span className="block text-ui-xs text-muted-foreground">{s.detail}</span></span>
              </label>
            ))}
          </fieldset>
          <div className="rounded-lg border border-border bg-muted/30 p-3" data-testid="demo-loop">
            <div className="mb-1.5 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">The demo loop</div>
            <ol className="space-y-1.5">
              {LOOP.map((t, i) => (
                <li key={i} className="flex gap-2 text-ui-xs leading-relaxed">
                  <span className="grid h-5 w-5 shrink-0 place-items-center rounded-full bg-primary/15 font-mono text-ui-2xs font-bold text-primary">{i + 1}</span>{t}
                </li>
              ))}
            </ol>
          </div>
          {error && <div role="alert" className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/8 px-3 py-2 text-ui-xs text-destructive" data-testid="simulate-error"><AlertTriangle size={14} className="mt-px shrink-0" />{error}</div>}
          {result && (
            <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4, ease: "easeOut" }}
              className="space-y-1 rounded-lg border border-success/40 bg-success/10 p-3 text-ui-xs" data-testid="simulate-result" role="status">
              <div className="flex items-center gap-2 text-ui-sm font-bold text-success"><CheckCircle2 size={15} /> Sandbox change made{result.executed_by ? <> by <span className="font-mono">{result.executed_by}</span></> : null}</div>
              <div className="text-muted-foreground">
                Watch this inbox — a critical alert is expected within {left !== null && left > 0 ? <span className="font-mono text-foreground">{left} s</span> : "the next poller cycle"}.
              </div>
              {result.change !== undefined && <pre className="max-h-32 overflow-auto rounded bg-background/60 p-2 font-mono text-ui-2xs">{JSON.stringify(result.change, null, 2)}</pre>}
            </motion.div>
          )}
        </div>
      </Modal>
    </>
  );
}
