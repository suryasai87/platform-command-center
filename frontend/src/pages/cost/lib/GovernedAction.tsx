// The one-click governed fix for cost items: frontend-security's RemediateButton (plan → reason → request → approval →
// signed token → execute). The button carries the expected scope (LIVE / DRY-RUN); the server decides at plan time —
// LIVE only for sandbox ledger objects with PCC_EXECUTION_MODE=sandbox_live, everything else is a recorded dry-run.
// Anyone may open it to read the plan; creating the request needs finops_admin (the drawer says so).
import { RemediateButton } from "../../../components/remediation";
import { useMe } from "../../../context/Me";

export function GovernedAction({ originType, originId, actionType, params, label, isSandbox, size = "sm", variant = "secondary", onChanged }: {
  originType: "alert" | "finding" | "recommendation" | "manual";
  originId?: string | null;
  actionType: string;
  params: Record<string, unknown>;
  label?: string;
  isSandbox?: boolean;
  size?: "sm" | "md";
  variant?: "primary" | "secondary" | "ghost" | "danger" | "cta";
  onChanged?: () => void;
}) {
  const { me } = useMe();
  const review = actionType === "submit_for_review";
  const mode = review ? null : isSandbox && me?.execution_mode === "sandbox_live" ? "live" : "dry_run";
  return (
    <span className="inline-flex items-center" data-testid="governed-action" data-action={actionType} data-mode={mode ?? "review"}>
      <RemediateButton origin_type={originType} origin_id={originId ?? null} action_type={actionType} params={params} label={label}
        size={size} variant={variant} mode={mode} onChanged={onChanged} />
    </span>
  );
}
