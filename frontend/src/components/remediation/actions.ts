// Client-side view of the remediation action catalogue (contracts/actions.md). Display only: the server's plan is the
// source of truth for risk, mode and calls — these labels/verbs/confirm words just make the UI readable.
import type { Me, Role, Severity } from "../../lib/types";

export type ActionDomain = "security" | "cost" | "both";

export interface ActionMeta {
  label: string;
  /** short button verb */
  verb: string;
  /** the word the user types to confirm execution */
  confirm: string;
  domain: ActionDomain;
  risk: Severity;
}

export const ACTIONS: Record<string, ActionMeta> = {
  uc_revoke: { label: "Revoke Unity Catalog privilege", verb: "Revoke", confirm: "REVOKE", domain: "security", risk: "high" },
  uc_grant: { label: "Grant Unity Catalog privilege", verb: "Grant", confirm: "GRANT", domain: "security", risk: "high" },
  uc_transfer_owner: { label: "Transfer ownership", verb: "Transfer owner", confirm: "TRANSFER", domain: "security", risk: "critical" },
  ws_acl_remove: { label: "Remove workspace ACL entry", verb: "Remove ACL", confirm: "REMOVE", domain: "security", risk: "high" },
  ws_acl_add: { label: "Add workspace ACL entry", verb: "Add ACL", confirm: "ADD", domain: "security", risk: "medium" },
  identity_suspend: { label: "Suspend identity", verb: "Suspend", confirm: "SUSPEND", domain: "security", risk: "critical" },
  identity_reactivate: { label: "Reactivate identity", verb: "Reactivate", confirm: "REACTIVATE", domain: "security", risk: "medium" },
  entitlement_remove: { label: "Remove entitlement", verb: "Remove entitlement", confirm: "REMOVE", domain: "security", risk: "high" },
  entitlement_add: { label: "Add entitlement", verb: "Add entitlement", confirm: "ADD", domain: "security", risk: "high" },
  group_member_remove: { label: "Remove group member", verb: "Remove from group", confirm: "REMOVE", domain: "security", risk: "high" },
  group_member_add: { label: "Add group member", verb: "Add to group", confirm: "ADD", domain: "security", risk: "high" },
  cluster_terminate: { label: "Terminate cluster", verb: "Terminate", confirm: "TERMINATE", domain: "cost", risk: "medium" },
  cluster_set_autotermination: { label: "Set cluster auto-termination", verb: "Set auto-termination", confirm: "APPLY", domain: "cost", risk: "low" },
  cluster_resize: { label: "Resize cluster", verb: "Resize", confirm: "RESIZE", domain: "cost", risk: "medium" },
  warehouse_stop: { label: "Stop SQL warehouse", verb: "Stop", confirm: "STOP", domain: "cost", risk: "low" },
  warehouse_resize: { label: "Resize SQL warehouse", verb: "Resize", confirm: "RESIZE", domain: "cost", risk: "medium" },
  warehouse_set_autostop: { label: "Set warehouse auto-stop", verb: "Set auto-stop", confirm: "APPLY", domain: "cost", risk: "low" },
  job_pause_schedule: { label: "Pause job schedule", verb: "Pause schedule", confirm: "PAUSE", domain: "cost", risk: "low" },
  serving_scale_to_zero: { label: "Enable scale-to-zero", verb: "Scale to zero", confirm: "APPLY", domain: "cost", risk: "medium" },
  submit_for_review: { label: "Submit for review", verb: "Submit for review", confirm: "SUBMIT", domain: "both", risk: "low" },
};

const humanAction = (t: string) => t.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase());

export function actionMeta(actionType: string | null | undefined): ActionMeta {
  const t = actionType ?? "";
  return ACTIONS[t] ?? { label: humanAction(t || "action"), verb: humanAction(t || "Remediate"), confirm: "EXECUTE", domain: "security", risk: "medium" };
}

/** Roles that may CREATE a request for this action ([sec] security, [fin] cost; both for submit_for_review). */
export function creatorRoles(actionType: string): Role[] {
  const d = actionMeta(actionType).domain;
  return d === "cost" ? ["finops_admin"] : d === "security" ? ["security_admin"] : ["security_admin", "finops_admin"];
}

/** Roles that may approve/reject ([apr]): approver + the domain admin (platform_admin is implied by can()). */
export function approverRoles(actionType: string): Role[] {
  const d = actionMeta(actionType).domain;
  return d === "cost" ? ["approver", "finops_admin"] : d === "security" ? ["approver", "security_admin"] : ["approver", "security_admin", "finops_admin"];
}

/** Why a write is not possible for this user right now (null = allowed). */
export function writeBlocker(me: Me | null, can: (...r: Role[]) => boolean, roles: Role[]): string | null {
  if (!me) return "Signed-in user unavailable — reload the page.";
  if (me.anonymous) return "Sign in to make changes.";
  if (me.kiosk) return "This deployment is read-only (kiosk mode) — nothing can be changed.";
  if (!can(...roles)) return `Needs role ${roles.map((r) => r.replace(/_/g, " ")).join(" or ")} (or platform admin).`;
  return null;
}

/** App route for the object a request came from. */
export function originRoute(originType: string | null | undefined, originId: string | null | undefined): string | null {
  if (!originId) return null;
  switch (originType) {
    case "alert": return `/security/alerts/${encodeURIComponent(originId)}`;
    case "finding": return `/security/findings/${encodeURIComponent(originId)}`;
    case "recommendation": return `/cost/optimization?rec=${encodeURIComponent(originId)}`;
    case "certification": return `/security/certifications/${encodeURIComponent(originId.split(":")[0])}`;
    case "rollback": return `/remediation/${encodeURIComponent(originId)}`;
    default: return null;
  }
}

/** Terminal request states (no further workflow action except rollback after executed). */
export const TERMINAL = new Set(["rejected", "cancelled", "expired", "executed", "failed", "rolled_back", "closed"]);

/** Plain-English one-liner of the params (for list rows). */
export function targetSummary(params: Record<string, unknown> | null | undefined): string {
  if (!params) return "—";
  const p = params as Record<string, unknown>;
  const pick = (k: string) => (p[k] === undefined || p[k] === null || p[k] === "" ? null : Array.isArray(p[k]) ? (p[k] as unknown[]).join(", ") : String(p[k]));
  const privs = pick("privileges") ?? pick("permission_level") ?? pick("entitlement");
  const who = pick("principal") ?? pick("principal_key") ?? pick("new_owner");
  const what = pick("securable_full_name") ?? pick("object_id") ?? pick("group") ?? pick("cluster_id") ?? pick("warehouse_id")
    ?? pick("job_id") ?? pick("endpoint_name") ?? pick("subject");
  return [privs, who && `· ${who}`, what && `on ${what}`].filter(Boolean).join(" ") || JSON.stringify(params);
}
