import { KeyRound, Link2 } from "lucide-react";
import { LEGEND_PRODUCTS, PRODUCTS } from "./config";
import { FRAME, LogoChip, lanePaint } from "./paint";
import type { ErLane, ErLevel } from "./types";
import { cx } from "./ui";

function Line({ color, kind }: { color: string; kind: "fk" | "dotted" | "arrow" }) {
  return (
    <svg width="46" height="14" viewBox="0 0 46 14" aria-hidden="true" className="shrink-0">
      <path d="M2,7 L44,7" stroke={color} strokeWidth="1.6" strokeDasharray={kind === "dotted" ? "2 5" : undefined} strokeLinecap="round" />
      {kind === "fk" && <><path d="M14,7 L2,1.5 M14,7 L2,7 M14,7 L2,12.5" stroke={color} strokeWidth="1.6" fill="none" /><path d="M36,1.5 L36,12.5" stroke={color} strokeWidth="1.6" /></>}
      {kind === "arrow" && <path d="M44,7 L34,2 L34,12 Z" fill={color} />}
    </svg>
  );
}

/** Legend (data-testid erd-legend): lanes, products, line styles and key icons for the current level. */
export function Legend({ level, lanes, dark, className }: { level: ErLevel; lanes: ErLane[]; dark: boolean; className?: string }) {
  const fk = lanePaint(229, 55, dark).edge;
  return (
    <div data-testid="erd-legend" className={cx("rounded-xl border border-border bg-card px-4 py-3 text-[length:var(--text-ui-xs,11.5px)]", className)}>
      <div className="grid gap-x-6 gap-y-2 lg:grid-cols-[1fr_1.3fr_1.2fr]">
        <ul className="flex flex-wrap content-start gap-x-3.5 gap-y-1.5" aria-label="Layers">
          {lanes.map((l) => (
            <li key={l.id} className="inline-flex items-center gap-1.5">
              <span aria-hidden className="h-3 w-3 rounded-[4px]" style={{ background: lanePaint(l.hue, l.sat, dark).accent }} />
              {l.title}
            </li>
          ))}
        </ul>
        <ul className="grid gap-1.5" aria-label="Databricks products">
          {LEGEND_PRODUCTS.map((k) => (
            <li key={k} className="flex items-start gap-2">
              <LogoChip name={k} size={13} label={PRODUCTS[k].label} className="mt-px" />
              <span><b className="font-semibold text-foreground">{PRODUCTS[k].label}</b><span className="text-muted-foreground"> · {PRODUCTS[k].role}</span></span>
            </li>
          ))}
        </ul>
        <ul className="grid content-start gap-1.5" aria-label="Line styles">
          {level === "architecture"
            ? <li className="flex items-center gap-2"><Line color={fk} kind="arrow" /><span className="text-muted-foreground">Data or control flow, labelled with how it moves</span></li>
            : <li className="flex items-center gap-2"><Line color={fk} kind="fk" /><span className="text-muted-foreground">{level === "domain" ? "Records in one domain point at another (count of keys)" : "Logical foreign key: crow's foot = many, bar = one (documented, not enforced)"}</span></li>}
          <li className="flex items-center gap-2"><Line color={FRAME.external(dark).link} kind="dotted" /><span className="text-muted-foreground">Read-only link from a platform source outside the app boundary</span></li>
          <li className="flex items-center gap-2">
            <span aria-hidden className="h-3.5 w-[46px] shrink-0 rounded-md border-2 border-dashed" style={{ borderColor: FRAME.databricks(dark).stroke }} />
            <span className="text-muted-foreground">The app boundary (what this app owns)</span>
          </li>
          {level === "column" && (
            <li className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-muted-foreground">
              <span className="inline-flex items-center gap-1"><KeyRound size={11} className="text-warning" aria-hidden /> primary key</span>
              <span className="inline-flex items-center gap-1"><Link2 size={11} style={{ color: fk }} aria-hidden /> foreign key</span>
            </li>
          )}
        </ul>
      </div>
    </div>
  );
}
