// How It Works — the intro page (first in the sidebar): the animated Sources → Collect → Store → Decide → Act flow
// with a numbered STEPS legend that spotlights its boxes, the six pillars mapped to the pages that deliver them, the
// honesty model (cost basis, coverage, unknown ≠ false, source tiers), the safety model (sandbox-live vs dry-run,
// approvals, break-glass, signed one-use token, rollback, hash-chained audit) and the Where-it-runs links.
import { AnimatePresence, motion } from "framer-motion";
import {
  ArrowRight, BellRing, Eye, FileCheck2, Fingerprint, GitBranch, KeyRound, Lightbulb, Link2, Lock, RotateCcw, Scale, ShieldAlert,
  ShieldCheck, Undo2, Workflow, Wrench,
} from "lucide-react";
import { ReactNode, useState } from "react";
import { Link } from "react-router-dom";
import { BasisBadge, Card, FlowDiagram, NotAvailable, PageHeader, SourcePill, StatusChip } from "../../components";
import { useMe } from "../../context/Me";
import { useApi } from "../../hooks/useApi";
import { BASIS_EXPLAIN } from "../../lib/format";
import type { Basis } from "../../lib/types";
import type { PlatformResources } from "../../lib/types";
import { itemsOf, LivePill } from "../admin/shared";
import { EDGES, FLOW_HEIGHT, FLOW_WIDTH, LANES, NODES, STEPS } from "./flow";
import { groupsOf, WhereItRuns } from "./WhereItRuns";

interface Pillar { id: string; title: string; claim: string; icon: ReactNode; links: { to: string; label: string; what: string }[] }

const PILLARS: Pillar[] = [
  { id: "visibility", title: "Visibility", claim: "Every identity, grant, admin and dollar in one place.", icon: <Eye size={16} />, links: [
    { to: "/security/access", label: "Access Explorer", what: "user- and object-centric effective access" },
    { to: "/security/privileged", label: "Privileged Access", what: "admins, owners, MANAGE holders" },
    { to: "/cost/explorer", label: "Cost Explorer", what: "billed and list spend, any dimension" },
  ] },
  { id: "traceability", title: "Traceability", claim: "How access was granted, and when it changed.", icon: <GitBranch size={16} />, links: [
    { to: "/security/history", label: "History & Diffs", what: "snapshots, diffs, privilege-change timeline" },
    { to: "/security/access", label: "Permission paths", what: "principal → group → grant → securable" },
    { to: "/data-model", label: "Data Model", what: "every table, down to its columns" },
  ] },
  { id: "intelligence", title: "Intelligence", claim: "Rank what matters; estimate what it costs.", icon: <Lightbulb size={16} />, links: [
    { to: "/security/findings", label: "Risk Findings", what: "rule catalogue + SoD" },
    { to: "/cost/anomalies", label: "Anomalies", what: "robust z-score on billed cost" },
    { to: "/cost/budgets", label: "Budgets & Forecast", what: "projected month end (estimate)" },
    { to: "/genie", label: "Ask Genie", what: "plain-English questions, read-only" },
  ] },
  { id: "alerting", title: "Alerting", claim: "Hear about a risky change in minutes, not days.", icon: <BellRing size={16} />, links: [
    { to: "/security/alerts", label: "Alerts", what: "fast lane ≤ 2 min · audit ≤ 30 min · cost rules" },
    { to: "/admin", label: "Watch list & channels", what: "what the fast lane polls, who is notified" },
  ] },
  { id: "actionability", title: "Actionability", claim: "Fix it through one governed, approval-gated path.", icon: <Wrench size={16} />, links: [
    { to: "/remediation", label: "Remediation", what: "plan, approve, sign, execute, roll back" },
    { to: "/security/certifications", label: "Certifications", what: "keep / revoke reviews that open requests" },
    { to: "/cost/optimization", label: "Optimization", what: "savings recommendations → requests" },
  ] },
  { id: "accountability", title: "Accountability", claim: "Prove who did what, why, and who approved it.", icon: <FileCheck2 size={16} />, links: [
    { to: "/audit", label: "Audit Trail", what: "hash-chained, verifiable, exportable" },
    { to: "/security/compliance", label: "Compliance", what: "SOC 2 · ISO 27001 · NIST · HIPAA evidence" },
    { to: "/cost/chargeback", label: "Chargeback", what: "showback with the allocation rule named" },
  ] },
];

const BASES: Basis[] = ["billed", "list", "estimate", "allocated"];

interface ApprovalRule { risk: string; approvals_required?: number | null; allow_break_glass?: boolean | null; allow_self?: boolean | null }
const DEFAULT_APPROVAL: ApprovalRule[] = [
  { risk: "critical", approvals_required: 1, allow_break_glass: false, allow_self: false },
  { risk: "high", approvals_required: 1, allow_break_glass: false, allow_self: false },
  { risk: "medium", approvals_required: 1, allow_break_glass: true, allow_self: false },
  { risk: "low", approvals_required: 0, allow_break_glass: false, allow_self: true },
];
const RISK_ORDER = ["critical", "high", "medium", "low"];

function ruleText(r: ApprovalRule): string {
  if (r.allow_self) return "Self-approval allowed";
  const n = r.approvals_required ?? 1;
  const who = n <= 1 ? "A second approver (not the requester)" : `${n} approvers (not the requester)`;
  return r.allow_break_glass ? `${who}, or break-glass self-approval` : who;
}

function Section({ id, title, subtitle, children }: { id: string; title: string; subtitle: string; children: ReactNode }) {
  return (
    <section aria-labelledby={`${id}-title`} className="space-y-3" data-testid={`section-${id}`}>
      <div>
        <h2 id={`${id}-title`} className="text-ui-xl font-extrabold tracking-tight">{title}</h2>
        <p className="mt-0.5 text-ui-sm text-muted-foreground">{subtitle}</p>
      </div>
      {children}
    </section>
  );
}

function SafetyCard({ icon, title, children, delay, testId }: { icon: ReactNode; title: string; children: ReactNode; delay: number; testId?: string }) {
  return (
    <Card delay={delay} testId={testId} className="h-full" bodyClassName="space-y-1.5">
      <div className="flex items-center gap-2 text-ui-md font-bold">
        <span className="grid h-7 w-7 place-items-center rounded-md bg-db-lava/12 text-db-lava">{icon}</span>
        {title}
      </div>
      <div className="text-ui-xs leading-relaxed text-muted-foreground">{children}</div>
    </Card>
  );
}

export default function HowItWorks() {
  const { me } = useMe();
  const [step, setStep] = useState<number | null>(null);
  const active = STEPS.find((s) => s.n === step) ?? null;
  const resources = useApi<PlatformResources>("/platform/resources");
  const approval = useApi<unknown>("/admin/approval-policy");
  const liveRules = itemsOf<ApprovalRule>(approval.data).filter((r) => r && typeof r.risk === "string");
  const rules = (liveRules.length ? liveRules : DEFAULT_APPROVAL).slice().sort((a, b) => RISK_ORDER.indexOf(a.risk) - RISK_ORDER.indexOf(b.risk));
  const mode = me?.execution_mode;

  return (
    <div className="space-y-8" data-testid="how-it-works">
      <PageHeader eyebrow="Start here" title="How It Works" icon={<Workflow size={18} />}
        subtitle="From system tables, Unity Catalog, SCIM and audit logs to findings, alerts and governed, approval-gated remediation — every number labelled with where it came from."
        actions={<>
          {!resources.error && groupsOf(resources.data).length > 0 && (
            <LivePill what="The flow below explains the design; the Where-it-runs links are built from this deployment's settings at request time." />
          )}
          <Link to="/data-model" className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card/60 px-3 py-1.5 text-ui-xs font-semibold hover:bg-accent">Data model <ArrowRight size={13} /></Link>
          <Link to="/coverage" className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card/60 px-3 py-1.5 text-ui-xs font-semibold hover:bg-accent">Coverage <ArrowRight size={13} /></Link>
        </>} />

      <Card testId="flow-card" title="The flow" subtitle="Dots ride the paths data takes. Pick a step to spotlight the boxes it involves."
        actions={active ? <button type="button" onClick={() => setStep(null)} className="text-ui-xs font-semibold text-primary hover:underline">Show everything</button> : null}>
        <FlowDiagram nodes={NODES} edges={EDGES} lanes={LANES} width={FLOW_WIDTH} height={FLOW_HEIGHT}
          highlight={active?.nodes} badge={active ? `Step ${active.n}` : undefined} />
        <ol className="mt-4 grid gap-2 sm:grid-cols-2 xl:grid-cols-5" aria-label="Steps" data-testid="flow-steps">
          {STEPS.map((s) => {
            const on = step === s.n;
            return (
              <li key={s.n}>
                <button type="button" aria-pressed={on} onClick={() => setStep(on ? null : s.n)} data-testid={`step-${s.n}`}
                  className={`h-full w-full rounded-lg border p-2.5 text-left transition ${on ? "border-primary/60 bg-primary/10" : "border-border bg-card/40 hover:border-primary/40"}`}>
                  <div className="flex items-center gap-2">
                    <span className={`grid h-5 min-w-5 place-items-center rounded-full px-1 text-ui-2xs font-extrabold ${on ? "bg-primary text-primary-foreground" : "bg-muted text-foreground"}`}>{s.n}</span>
                    <span className="text-ui-sm font-bold leading-tight">{s.title}</span>
                  </div>
                  <p className="mt-1 text-ui-2xs leading-relaxed text-muted-foreground">{s.detail}</p>
                </button>
              </li>
            );
          })}
        </ol>
      </Card>

      <Section id="pillars" title="Six pillars, one loop" subtitle="Visibility → traceability → intelligence → alerting → actionability → accountability — and where each one lives in the app.">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-6">
          {PILLARS.map((p, i) => (
            <motion.div key={p.id} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.45, ease: "easeOut", delay: 0.06 * i }}
              className="glass relative flex flex-col rounded-xl p-3.5" data-testid={`pillar-${p.id}`}>
              <div className="flex items-center gap-2">
                <span className="grid h-7 w-7 place-items-center rounded-md bg-primary/12 text-primary">{p.icon}</span>
                <span className="font-mono text-ui-2xs text-muted-foreground">{String(i + 1).padStart(2, "0")}</span>
              </div>
              <div className="mt-2 text-ui-md font-extrabold">{p.title}</div>
              <p className="mt-0.5 text-ui-xs leading-snug text-muted-foreground">{p.claim}</p>
              <ul className="mt-2.5 space-y-1.5">
                {p.links.map((l) => (
                  <li key={l.label}>
                    <Link to={l.to} className="group block rounded-md px-1.5 py-1 -mx-1.5 hover:bg-accent">
                      <span className="flex items-center gap-1 text-ui-xs font-semibold text-foreground group-hover:text-primary">{l.label} <ArrowRight size={11} className="opacity-0 transition group-hover:opacity-100" /></span>
                      <span className="block text-ui-2xs text-muted-foreground">{l.what}</span>
                    </Link>
                  </li>
                ))}
              </ul>
              {i < PILLARS.length - 1 && (
                <motion.span aria-hidden className="absolute -right-2.5 top-1/2 z-10 hidden h-5 w-5 -translate-y-1/2 place-items-center rounded-full bg-background text-primary xl:grid"
                  animate={{ x: [0, 3, 0] }} transition={{ duration: 1.6, ease: "linear", repeat: Infinity, delay: i * 0.15 }}>
                  <ArrowRight size={13} />
                </motion.span>
              )}
            </motion.div>
          ))}
        </div>
      </Section>

      <Section id="honesty" title="The honesty model" subtitle="A number is only useful if you know what it is. Every figure says its basis; missing telemetry says so.">
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Every cost number carries its basis" icon={<Scale size={15} />} testId="honesty-basis">
            <ul className="space-y-2">
              {BASES.map((b) => (
                <li key={b} className="flex items-start gap-2.5">
                  <BasisBadge basis={b} className="mt-0.5 w-[74px] justify-center" />
                  <span className="text-ui-xs leading-relaxed text-muted-foreground">{BASIS_EXPLAIN[b].replace(/^[A-Za-z]+ — /, "")}</span>
                </li>
              ))}
            </ul>
          </Card>
          <Card title="Coverage, unknowns and where data came from" icon={<ShieldAlert size={15} />} testId="honesty-coverage">
            <div className="space-y-3 text-ui-xs leading-relaxed text-muted-foreground">
              <div>
                <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
                  <StatusChip status="live" tone="success" /> <StatusChip status="partial" tone="warning" /> <StatusChip status="not_available" label="not available" tone="neutral" />
                </div>
                Each telemetry source is live, partial or not available. Where it is missing, the page says so instead of estimating:
                <div className="mt-1.5"><NotAvailable compact what="Cloud infrastructure cost (VM, storage, network)" integration="AWS CUR / Azure Cost Management export" /></div>
                <Link to="/coverage" className="mt-1 inline-flex items-center gap-1 font-semibold text-primary hover:underline">See every source on Coverage <ArrowRight size={12} /></Link>
              </div>
              <div><b className="text-foreground">Unknown is not false.</b> When the collector cannot know (account admins need account-level APIs), the app shows “unknown”, never “no”.</div>
              <div>
                <b className="text-foreground">Every page has a source pill.</b> Reads try Lakebase first, then the warehouse, then a shipped synthetic estate that is always labelled:
                <div className="mt-1.5 flex flex-wrap gap-1.5"><SourcePill source="lakebase" /><SourcePill source="warehouse" /><SourcePill source="synthetic" /></div>
              </div>
            </div>
          </Card>
        </div>
      </Section>

      <Section id="safety" title="The safety model" subtitle="The app reads everything and changes almost nothing. Every change it does make is planned, approved, signed, logged and reversible.">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          <SafetyCard delay={0} icon={<Lock size={15} />} title="Live on the sandbox, dry-run everywhere else" testId="safety-mode">
            <span className="mb-1 flex flex-wrap items-center gap-1.5" data-testid="execution-mode">
              {mode === "sandbox_live" ? <StatusChip status="live" tone="success" label="This deployment: live on sandbox only" />
                : mode === "dry_run" ? <StatusChip status="dry_run" label="This deployment: dry-run everywhere" />
                : <StatusChip status="unknown" tone="neutral" label="Execution mode: unknown" />}
            </span>
            Only objects in the sandbox ownership ledger change for real. Everything else is a recorded dry-run labelled
            “Dry-run — no change made”, with a copy-paste CLI equivalent. The real admins group, metastore owner and account
            admins are always dry-run.
          </SafetyCard>
          <SafetyCard delay={1} icon={<ShieldCheck size={15} />} title="Two-person approval by risk" testId="safety-approval">
            <ul className="mb-1 space-y-1" data-testid="approval-rules">
              {rules.map((r) => (
                <li key={r.risk} className="flex items-start gap-2">
                  <StatusChip status={r.risk} tone={r.risk === "critical" || r.risk === "high" ? "danger" : r.risk === "medium" ? "warning" : "info"} className="mt-px w-[66px] justify-center" />
                  <span className="text-foreground">{ruleText(r)}</span>
                </li>
              ))}
            </ul>
            <span className="text-ui-2xs">{liveRules.length ? "This deployment's approval policy (admins change it in Admin → Approval policy)." : "Default policy shown; admins change it in Admin → Approval policy."}</span>
          </SafetyCard>
          <SafetyCard delay={2} icon={<ShieldAlert size={15} />} title="Break-glass, on the record">
            A medium-risk change can be self-approved in an emergency with a justification of at least 20 characters. It is
            flagged <span className="font-mono text-foreground">BREAK_GLASS</span> in the audit chain and opens a post-hoc review automatically.
          </SafetyCard>
          <SafetyCard delay={3} icon={<KeyRound size={15} />} title="Signed, one-use confirm token">
            Executing needs a token signed with HMAC-SHA256 over the request, its version, the plan hash and you, valid for
            10 minutes. The server re-plans first: drift marks the request stale (409); a replay returns the recorded result.
          </SafetyCard>
          <SafetyCard delay={4} icon={<Undo2 size={15} />} title="Rollback is a governed request too">
            Every plan carries its inverse call. After execution a rollback is offered — and it goes through the same plan,
            approval and token as the original change.
          </SafetyCard>
          <SafetyCard delay={5} icon={<Fingerprint size={15} />} title="Hash-chained audit trail">
            Each entry stores sha256 of the previous hash plus itself; updates and deletes are revoked from everyone. The
            Audit Trail page recomputes the chain on demand. <Link to="/audit" className="font-semibold text-primary hover:underline">Verify it</Link>
          </SafetyCard>
        </div>
        <AnimatePresence>
          {me?.kiosk && (
            <motion.p initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="flex items-center gap-1.5 text-ui-xs text-warning">
              <RotateCcw size={13} /> This deployment is read-only (kiosk mode): requests can be viewed but nothing is saved.
            </motion.p>
          )}
        </AnimatePresence>
      </Section>

      <WhereItRuns res={resources} />
      <p className="flex items-center gap-1.5 text-ui-2xs text-muted-foreground"><Link2 size={12} /> Genie answers questions; it never changes anything. Every change goes through Remediation.</p>
    </div>
  );
}
