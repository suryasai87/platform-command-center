// Ranked top-N list as an HTML bar chart (one series → one colour, value label at the bar end, the whole row is the
// hit target). Accessible: it is a real list of links/buttons, so it doubles as its own table view.
import { motion } from "framer-motion";
import { ReactNode } from "react";
import { Link } from "react-router-dom";
import { usd } from "../../../lib/format";
import { isNum } from "./costLib";
import { useChartPalette } from "./CostBits";

export interface RankItem { key: string; label: ReactNode; value: number | null | undefined; sub?: ReactNode; to?: string; onClick?: () => void; aside?: ReactNode }

export function RankList({ items, format = (v) => usd(v), testId = "rank-list", empty, max }: {
  items: RankItem[];
  format?: (v: number) => string;
  testId?: string;
  empty?: ReactNode;
  /** bar scale maximum (defaults to the largest value) */
  max?: number;
}) {
  const { colors } = useChartPalette();
  const top = max ?? Math.max(0, ...items.map((i) => (isNum(i.value) ? i.value : 0)));
  if (!items.length) return <>{empty ?? null}</>;
  return (
    <ol className="space-y-1" data-testid={testId}>
      {items.map((it, idx) => {
        const w = top > 0 && isNum(it.value) ? Math.max(1.5, (it.value / top) * 100) : 0;
        const body = (
          <>
            <div className="flex items-baseline justify-between gap-3">
              <span className="min-w-0 truncate text-ui-sm">{it.label}</span>
              <span className="shrink-0 font-mono text-ui-xs tabular-nums">{isNum(it.value) ? format(it.value) : "—"}</span>
            </div>
            <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-muted/70">
              <motion.div className="h-full rounded-full" style={{ background: colors[0] }} initial={{ width: 0 }} animate={{ width: `${w}%` }}
                transition={{ duration: 0.5, ease: "easeOut", delay: Math.min(idx, 8) * 0.03 }} />
            </div>
            {it.sub && <div className="mt-0.5 truncate text-ui-2xs text-muted-foreground">{it.sub}</div>}
          </>
        );
        const cls = "block w-full rounded-md px-2 py-1.5 text-left outline-none hover:bg-accent/70 focus-visible:ring-2 focus-visible:ring-ring";
        return (
          <li key={it.key} className="flex items-center gap-1" data-testid="rank-item">
            <div className="min-w-0 flex-1">
              {it.to ? <Link to={it.to} className={cls}>{body}</Link>
                : it.onClick ? <button type="button" onClick={it.onClick} className={cls}>{body}</button>
                  : <div className={cls.replace("hover:bg-accent/70", "")}>{body}</div>}
            </div>
            {it.aside && <div className="shrink-0">{it.aside}</div>}
          </li>
        );
      })}
    </ol>
  );
}
