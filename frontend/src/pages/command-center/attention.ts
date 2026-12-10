// "Needs your attention now": one ranked list merging security findings, critical alerts, budget breaches, spend
// anomalies and cost recommendations. Ranked by severity, then by the brief's priority (security before cost), then by
// dollar impact.
import type { Alert, Budget, Finding, Rec } from "../cost/lib/costTypes";
import { objectOf } from "../cost/lib/costLib";

export type AttentionKind = "alert" | "finding" | "budget" | "anomaly" | "recommendation";

export interface AttentionItem {
  id: string;
  kind: AttentionKind;
  domain: "security" | "cost";
  severity: string;
  title: string;
  detail?: string | null;
  /** $ impact (estimate for recs, billed for budgets) */
  impact?: { amount: number; basis: "billed" | "estimate"; method?: string | null; suffix?: string } | null;
  to: string;
  action?: { originType: "finding" | "recommendation"; originId: string; actionType: string; params: Record<string, unknown>; isSandbox: boolean } | null;
}

const SEV: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export function buildAttention({ findings, alerts, budgets, recs, anomaliesOpen }: {
  findings: Finding[];
  alerts: Alert[];
  budgets: Budget[];
  recs: Rec[];
  anomaliesOpen: number | null | undefined;
}): AttentionItem[] {
  const out: AttentionItem[] = [];
  for (const a of alerts) {
    out.push({
      id: `alert:${a.alert_id}`, kind: "alert", domain: a.category === "cost" ? "cost" : "security", severity: String(a.severity).toLowerCase(), title: a.title,
      detail: [a.identity, a.resource].filter(Boolean).join(" · ") || null, to: `/security/alerts/${encodeURIComponent(a.alert_id)}`,
    });
  }
  for (const f of findings) {
    if (f.state?.status && !["open", "in_review"].includes(f.state.status)) continue;
    const params = objectOf(f.remediation_params);
    out.push({
      id: `finding:${f.finding_id}`, kind: "finding", domain: "security", severity: String(f.severity).toLowerCase(), title: f.title,
      detail: [f.principal_name, f.securable].filter(Boolean).join(" → ") || f.recommendation || null,
      to: `/security/findings/${encodeURIComponent(f.finding_id)}`,
      action: f.remediation_action ? { originType: "finding", originId: f.finding_id, actionType: f.remediation_action, params, isSandbox: !!f.is_sandbox } : null,
    });
  }
  for (const b of budgets) {
    const s = b.status && typeof b.status === "object" ? { ...b, ...b.status } : b;
    if (b.active === false || (s.state !== "breached" && s.state !== "at_risk")) continue;
    const breached = s.state === "breached";
    out.push({
      id: `budget:${b.budget_id}`, kind: "budget", domain: "cost", severity: breached ? "high" : "medium",
      title: breached ? `Budget “${b.name}” breached` : `Budget “${b.name}” projected to breach`,
      detail: breached ? `month-to-date billed is over the ${Math.round(b.amount_usd).toLocaleString("en-US")} USD amount` : s.projected_breach_date ? `projected breach on ${s.projected_breach_date}` : "projected month end is above the amount",
      impact: breached && typeof s.spent_mtd === "number" ? { amount: s.spent_mtd - b.amount_usd, basis: "billed", suffix: "over" }
        : typeof s.projected_month_end === "number" ? { amount: s.projected_month_end - b.amount_usd, basis: "estimate", method: "projected month end − amount", suffix: "projected over" } : null,
      to: `/cost/budgets?budget=${encodeURIComponent(b.budget_id)}`,
    });
  }
  if (anomaliesOpen && anomaliesOpen > 0) {
    out.push({ id: "anomalies", kind: "anomaly", domain: "cost", severity: "medium", title: `${anomaliesOpen} open spend ${anomaliesOpen === 1 ? "anomaly" : "anomalies"}`, detail: "billed cost outside its normal range", to: "/cost/anomalies" });
  }
  for (const r of recs) {
    const params = objectOf(r.action_params);
    out.push({
      id: `rec:${r.rec_id}`, kind: "recommendation", domain: "cost", severity: String(r.severity).toLowerCase(), title: r.title,
      detail: [r.resource_name, r.owner].filter(Boolean).join(" · ") || null,
      impact: typeof r.est_monthly_savings === "number" && r.est_monthly_savings > 0 ? { amount: r.est_monthly_savings, basis: "estimate", method: r.savings_basis, suffix: "/mo" } : null,
      to: `/cost/optimization?rec=${encodeURIComponent(r.rec_id)}`,
      action: r.action_type ? { originType: "recommendation", originId: r.rec_id, actionType: r.action_type, params, isSandbox: !!r.is_sandbox } : null,
    });
  }
  return out.sort((a, b) => (SEV[a.severity] ?? 9) - (SEV[b.severity] ?? 9)
    || (a.domain === b.domain ? 0 : a.domain === "security" ? -1 : 1)
    || (b.impact?.amount ?? 0) - (a.impact?.amount ?? 0));
}
