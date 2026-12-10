import { ChevronRight, Crown, Database, GitBranch, KeyRound, ShieldCheck, User, Users } from "lucide-react";
import { ReactNode } from "react";
import { parseJson } from "../lib/format";
import type { PermissionStep } from "../lib/types";

const KIND: Record<string, { icon: ReactNode; cls: string; label: string }> = {
  principal: { icon: <User size={12} />, cls: "border-info/40 bg-info/10 text-info", label: "principal" },
  group: { icon: <Users size={12} />, cls: "border-violet/40 bg-violet/10 text-violet", label: "via group" },
  grant: { icon: <KeyRound size={12} />, cls: "border-warning/45 bg-warning/10 text-warning", label: "grant" },
  inherit: { icon: <GitBranch size={12} />, cls: "border-border bg-muted text-muted-foreground", label: "inherited" },
  owner: { icon: <Crown size={12} />, cls: "border-sev-high/45 bg-sev-high/10 text-sev-high", label: "ownership" },
  admin: { icon: <ShieldCheck size={12} />, cls: "border-destructive/45 bg-destructive/10 text-destructive", label: "admin role" },
  object: { icon: <Database size={12} />, cls: "border-success/40 bg-success/10 text-success", label: "object" },
};

/**
 * How a principal holds a privilege: the `permission_path` JSON steps (`[{kind, label}]`, a JSON string or an
 * array) as connected chips — principal → group → grant → inherit → object. Bad input renders as plain text.
 */
export function PermissionPath({ path, compact = false, testId = "permission-path" }: {
  path: PermissionStep[] | string | null | undefined;
  compact?: boolean;
  testId?: string;
}) {
  const steps = Array.isArray(path) ? path : parseJson<PermissionStep[] | null>(path, null);
  if (!steps || !Array.isArray(steps) || !steps.length) {
    return typeof path === "string" && path ? <span className="font-mono text-ui-xs text-muted-foreground" data-testid={testId}>{path}</span>
      : <span className="text-muted-foreground" data-testid={testId}>—</span>;
  }
  return (
    <ol className={`flex flex-wrap items-center ${compact ? "gap-1" : "gap-1.5"}`} data-testid={testId} aria-label="Permission path">
      {steps.map((s, i) => {
        const k = KIND[String(s?.kind ?? "").toLowerCase()] ?? { icon: null, cls: "border-border bg-muted text-muted-foreground", label: String(s?.kind ?? "step") };
        return (
          <li key={i} className="flex items-center gap-1.5" data-testid="path-step" data-kind={s?.kind}>
            {i > 0 && <ChevronRight size={13} className="shrink-0 text-muted-foreground" aria-hidden="true" />}
            <span title={k.label} className={`inline-flex max-w-[22rem] items-center gap-1 rounded-md border px-1.5 py-0.5 text-ui-2xs font-semibold ${k.cls}`}>
              {k.icon}
              <span className="truncate">{String(s?.label ?? "")}</span>
            </span>
          </li>
        );
      })}
    </ol>
  );
}
