// Shared remediation UI (frontend-security). Other pages import from "../../components/remediation".
//
//   <RemediateButton origin_type origin_id action_type params label? size? variant? mode? disabledReason? onCreated? onChanged? />
//       opens <RemediationDrawer>: POST /api/remediation/preview → plan (calls, rollback, CLI, blast radius, risk,
//       LIVE vs DRY-RUN + scope_reason) → reason → POST /api/remediation/requests → optional swap to RequestDrawer.
//   <RequestDrawer requestId onClose onChanged? />   (open when requestId is non-null)
//       GET /api/remediation/requests/{id}; approve / reject / break-glass (≥ 20 chars) / cancel /
//       execute (execute/preview → typed confirm → execute {token}) / rollback; approval rule, execution log, audit.
//   <RequestLink requestId label? />                  inline link opening the RequestDrawer
//   <ModeBanner mode scopeReason? executed? />  <PlanView plan />
export { ACTIONS, actionMeta, approverRoles, creatorRoles, originRoute, targetSummary, TERMINAL, writeBlocker } from "./actions";
export type { ActionDomain, ActionMeta } from "./actions";
export { Floating } from "./Floating";
export { BlastRadiusView, ModeBanner, PlanView } from "./PlanView";
export { RemediateButton } from "./RemediateButton";
export type { RemediateButtonProps } from "./RemediateButton";
export { approvalHint, REASON_MIN, RemediationDrawer } from "./RemediationDrawer";
export type { RemediationDrawerProps } from "./RemediationDrawer";
export { BREAK_GLASS_MIN, RequestDrawer, RequestLink } from "./RequestDrawer";
export type { RequestDrawerProps } from "./RequestDrawer";
export type * from "./types";
