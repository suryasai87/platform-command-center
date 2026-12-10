import { Wrench } from "lucide-react";
import { ReactNode, useState } from "react";
import { Button } from "../ui";
import { actionMeta } from "./actions";
import { Floating } from "./Floating";
import { RemediationDrawer } from "./RemediationDrawer";
import { RequestDrawer } from "./RequestDrawer";
import type { Mode, OriginType, RemediationRequest } from "./types";

export interface RemediateButtonProps {
  origin_type: OriginType | string;
  origin_id?: string | null;
  action_type: string;
  params: Record<string, unknown>;
  /** button text (defaults to the action verb, e.g. "Revoke") */
  label?: string;
  size?: "sm" | "md";
  variant?: "primary" | "secondary" | "ghost" | "danger" | "cta";
  /** live/dry_run hint from the source (alert suggested_actions) — the drawer shows the server's verdict */
  mode?: Mode | null;
  /** disable with this reason (tooltip) */
  disabledReason?: string | null;
  icon?: ReactNode;
  className?: string;
  testId?: string;
  onCreated?: (request: RemediationRequest) => void;
  /** after any later workflow change in the request drawer */
  onChanged?: () => void;
}

/**
 * Opens the RemediationDrawer (plan preview → reason → request). Anyone can open it to read the plan; creating the
 * request needs the domain role ([sec] / [fin]). After creation it can swap to the RequestDrawer.
 */
export function RemediateButton({ origin_type, origin_id, action_type, params, label, size = "sm", variant = "secondary", mode,
  disabledReason, icon, className = "", testId = "remediate-button", onCreated, onChanged }: RemediateButtonProps) {
  const [open, setOpen] = useState(false);
  const [mounted, setMounted] = useState(false);
  const [requestId, setRequestId] = useState<string | null>(null);
  const meta = actionMeta(action_type);
  const text = label ?? meta.verb;
  return (
    <>
      <Button size={size} variant={variant} icon={icon ?? <Wrench size={size === "sm" ? 12 : 14} />} className={className}
        disabled={!!disabledReason} title={disabledReason ?? `${meta.label} — preview the plan, then submit for approval`}
        data-testid={testId} data-action={action_type}
        onClick={(e) => { e.stopPropagation(); setMounted(true); setOpen(true); }}>
        {text}
        {mode && (
          <span className={`ml-0.5 rounded px-1 text-[0.85em] font-bold ${["cta", "danger", "primary"].includes(variant) ? "bg-white/25 text-white" : mode === "live" ? "bg-db-lava/20 text-db-lava" : "bg-violet/20 text-violet"}`}>
            {mode === "live" ? "LIVE" : "DRY-RUN"}
          </span>
        )}
      </Button>
      {mounted && (
        <Floating>
          <RemediationDrawer open={open} onClose={() => setOpen(false)} origin_type={origin_type} origin_id={origin_id ?? null}
            action_type={action_type} params={params} label={meta.label}
            onCreated={(r) => { onCreated?.(r); onChanged?.(); }}
            onOpenRequest={(id) => { setOpen(false); setRequestId(id); }} />
          <RequestDrawer requestId={requestId} onClose={() => setRequestId(null)} onChanged={() => onChanged?.()} />
        </Floating>
      )}
    </>
  );
}
