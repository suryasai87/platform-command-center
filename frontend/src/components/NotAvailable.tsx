import { PlugZap } from "lucide-react";

/**
 * Honesty rule: where telemetry is missing say so — "not available — integration required: X" — never an
 * estimate dressed as fact. Use with the `coverage` table's `integration_required`.
 */
export function NotAvailable({ what, integration, compact = false }: { what: string; integration?: string | null; compact?: boolean }) {
  return (
    <div data-testid="not-available"
      className={`flex items-start gap-2 rounded-lg border border-dashed border-border text-muted-foreground ${compact ? "px-2.5 py-1.5 text-ui-2xs" : "px-3 py-2.5 text-ui-xs"}`}>
      <PlugZap size={compact ? 12 : 14} className="mt-px shrink-0" />
      <span><span className="font-semibold text-foreground">{what}</span>: not available{integration ? <> — integration required: {integration}</> : null}</span>
    </div>
  );
}
