import { BASIS_EXPLAIN, BASIS_LABEL } from "../lib/format";
import type { Basis } from "../lib/types";
import { Tooltip } from "./Tooltip";

const CLS: Record<Basis, string> = {
  billed: "border-basis-billed/40 bg-basis-billed/10 text-basis-billed",
  list: "border-basis-list/40 bg-basis-list/10 text-basis-list",
  estimate: "border-basis-estimate/40 bg-basis-estimate/10 text-basis-estimate",
  allocated: "border-basis-allocated/40 bg-basis-allocated/10 text-basis-allocated",
};

/**
 * The basis of a money number: billed / list / estimate / allocated. `method` (estimates) or `rule` (allocations)
 * is appended to the tooltip — the honesty rule says an estimate is never shown without its method.
 */
export function BasisBadge({ basis, method, rule, className = "" }: { basis: Basis; method?: string | null; rule?: string | null; className?: string }) {
  return (
    <Tooltip width={300} content={
      <span className="block space-y-1">
        <span className="block">{BASIS_EXPLAIN[basis]}</span>
        {method && <span className="block text-muted-foreground" data-testid="basis-method">Method: {method}</span>}
        {rule && <span className="block text-muted-foreground" data-testid="basis-rule">Rule: {rule}</span>}
      </span>
    }>
      <span tabIndex={0} data-testid="basis-badge" data-basis={basis}
        className={`inline-flex items-center whitespace-nowrap rounded border px-1.5 py-px text-ui-2xs font-bold uppercase tracking-wide ${CLS[basis]} ${className}`}>
        {BASIS_LABEL[basis]}
      </span>
    </Tooltip>
  );
}
