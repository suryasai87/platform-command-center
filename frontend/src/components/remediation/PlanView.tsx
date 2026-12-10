import { Check, Copy, FlaskConical, Radio, RotateCcw, Terminal, Users } from "lucide-react";
import { ReactNode, useState } from "react";
import { SeverityBadge } from "../SeverityBadge";
import type { BlastRadius, Mode, Plan, PlanCall } from "./types";

/**
 * LIVE vs DRY-RUN banner. LIVE = the target is a sandbox ledger object and the deployment runs sandbox_live — the
 * call really happens. DRY-RUN = the exact calls are recorded as "would execute"; nothing on the platform changes.
 */
export function ModeBanner({ mode, scopeReason, executed = false, testId = "mode-banner" }: {
  mode: Mode | string | null | undefined;
  scopeReason?: string | null;
  /** the request already ran (wording switches to past tense) */
  executed?: boolean;
  testId?: string;
}) {
  const live = mode === "live";
  return (
    <div role="note" data-testid={testId} data-mode={live ? "live" : "dry_run"}
      className={`flex items-start gap-2.5 rounded-lg border px-3 py-2.5 ${live ? "border-db-lava/50 bg-db-lava/10" : "border-violet/45 bg-violet/10"}`}>
      <span className={`mt-px grid h-6 w-6 shrink-0 place-items-center rounded-md ${live ? "bg-db-lava text-white" : "bg-violet/25 text-violet"}`}>
        {live ? <Radio size={14} /> : <FlaskConical size={14} />}
      </span>
      <div className="min-w-0 text-ui-xs leading-relaxed">
        <div className={`text-ui-sm font-extrabold tracking-wide ${live ? "text-db-lava" : "text-violet"}`}>
          {live ? (executed ? "LIVE — executed on a sandbox object" : "LIVE — this will change a sandbox object")
            : (executed ? "DRY-RUN — no change made" : "DRY-RUN — no change will be made")}
        </div>
        <div className="text-muted-foreground">
          {live
            ? "The target is in the sandbox ownership ledger and the deployment runs in sandbox-live mode, so the call below is really made (and audited by Unity Catalog / SCIM)."
            : "The request still goes through approval and the audit chain; the exact calls are recorded as “would execute” with a copy-paste CLI equivalent. Nothing on the platform changes."}
        </div>
        {scopeReason && <div className="mt-1 font-mono text-ui-2xs text-foreground/80" data-testid="scope-reason">Scope: {scopeReason}</div>}
      </div>
    </div>
  );
}

function CallRow({ call, testId }: { call: PlanCall; testId: string }) {
  const body = call.body === undefined || call.body === null ? null : typeof call.body === "string" ? call.body : JSON.stringify(call.body, null, 2);
  return (
    <li className="rounded-lg border border-border bg-muted/30 p-2" data-testid={testId}>
      <div className="flex flex-wrap items-center gap-2 font-mono text-ui-2xs">
        <span className="rounded bg-info/15 px-1.5 py-px font-bold text-info">{call.method}</span>
        <span className="break-all text-foreground">{call.path}</span>
        {call.executor && <span className="rounded border border-border px-1.5 text-muted-foreground">{call.executor}</span>}
      </div>
      {call.description && <div className="mt-1 text-ui-2xs text-muted-foreground">{call.description}</div>}
      {body && <pre className="mt-1.5 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-background/60 p-2 font-mono text-ui-2xs leading-relaxed">{body}</pre>}
    </li>
  );
}

function CopyLine({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="group flex items-start gap-2 rounded bg-background/70 px-2 py-1.5 font-mono text-ui-2xs" data-testid="plan-cli-line">
      <span className="select-none text-muted-foreground">$</span>
      <code className="min-w-0 flex-1 whitespace-pre-wrap break-all">{text}</code>
      <button type="button" aria-label="Copy command" title="Copy command"
        onClick={() => { void navigator.clipboard?.writeText(text); setDone(true); setTimeout(() => setDone(false), 1200); }}
        className="shrink-0 rounded p-0.5 text-muted-foreground hover:bg-accent hover:text-foreground">
        {done ? <Check size={12} /> : <Copy size={12} />}
      </button>
    </div>
  );
}

function radiusValue(v: number | string[] | null | undefined): ReactNode {
  if (v === null || v === undefined) return <span className="text-muted-foreground">unknown</span>;
  if (typeof v === "number") return <span className="num font-semibold">{v.toLocaleString()}</span>;
  if (!v.length) return <span className="num font-semibold">0</span>;
  return (
    <span className="block">
      <span className="num font-semibold">{v.length.toLocaleString()}</span>
      <span className="mt-0.5 block break-all font-mono text-ui-2xs text-muted-foreground">{v.slice(0, 8).join(", ")}{v.length > 8 ? ` … +${v.length - 8}` : ""}</span>
    </span>
  );
}

export function BlastRadiusView({ radius }: { radius: BlastRadius | null | undefined }) {
  return (
    <div className="rounded-lg border border-border p-2.5" data-testid="blast-radius">
      <div className="mb-1.5 flex items-center gap-1.5 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground"><Users size={12} /> Blast radius</div>
      {radius ? (
        <>
          <div className="grid grid-cols-2 gap-3 text-ui-xs">
            <div><div className="text-muted-foreground">Principals affected</div>{radiusValue(radius.principals)}</div>
            <div><div className="text-muted-foreground">Objects affected</div>{radiusValue(radius.objects)}</div>
          </div>
          {radius.summary && <p className="mt-1.5 text-ui-xs leading-relaxed">{radius.summary}</p>}
        </>
      ) : <p className="text-ui-xs text-muted-foreground">Not computed for this action.</p>}
    </div>
  );
}

/** The plan: exact calls, rollback (inverse calls), CLI equivalent, blast radius and risk. */
export function PlanView({ plan, testId = "plan-view" }: { plan: Plan; testId?: string }) {
  return (
    <div className="space-y-3" data-testid={testId}>
      <div className="flex flex-wrap items-center gap-2 text-ui-xs">
        <span className="font-semibold text-muted-foreground">Risk</span>
        <SeverityBadge severity={plan.risk} />
        {plan.executor && <><span className="font-semibold text-muted-foreground">Executor</span><span className="font-mono">{plan.executor}</span></>}
      </div>
      <section>
        <h3 className="mb-1.5 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">
          {plan.mode === "live" ? "Exact API calls" : "Exact API calls (recorded as “would execute”)"}
        </h3>
        {plan.calls?.length ? (
          <ol className="space-y-1.5">{plan.calls.map((c, i) => <CallRow key={i} call={c} testId="plan-call" />)}</ol>
        ) : <p className="text-ui-xs text-muted-foreground">No platform API call — this action only records a workflow item.</p>}
      </section>
      <section>
        <h3 className="mb-1.5 flex items-center gap-1.5 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground"><RotateCcw size={12} /> Rollback (inverse)</h3>
        {plan.rollback?.length ? (
          <ol className="space-y-1.5">{plan.rollback.map((c, i) => <CallRow key={i} call={c} testId="plan-rollback" />)}</ol>
        ) : <p className="text-ui-xs text-muted-foreground">No inverse call (nothing to roll back).</p>}
      </section>
      {plan.cli?.length > 0 && (
        <section>
          <h3 className="mb-1.5 flex items-center gap-1.5 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground"><Terminal size={12} /> CLI equivalent</h3>
          <div className="space-y-1" data-testid="plan-cli">{plan.cli.map((l, i) => <CopyLine key={i} text={l} />)}</div>
        </section>
      )}
      <BlastRadiusView radius={plan.blast_radius} />
    </div>
  );
}
