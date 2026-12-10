// The interactive canvas (lazy chunk with @xyflow/react). xyflow provides the viewport (wheel / pinch zoom, pan,
// fit, controls); every rectangle and edge path comes from layout.ts, so what you see is exactly what the SVG / PNG
// export draws. Edges are one SVG overlay node: they render without handle measurement (works in tests too) and
// carry the animated dots (still dots under prefers-reduced-motion).
import { Background, Controls, ReactFlow, ReactFlowProvider, useReactFlow, useStore, type Node, type NodeProps } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useReducedMotion } from "framer-motion";
import { ArrowRight, KeyRound, Link2, ZoomIn } from "lucide-react";
import { createContext, memo, useCallback, useContext, useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { PRODUCTS } from "./config";
import {
  DIMS, neighbours, type ArchBox, type CellBox, type DomainBox, type EdgeGeom, type ErLayout, type ExternalBox, type LaneBox,
  type PanelBox, type Rect, type TableBox,
} from "./layout";
import { FRAME, LogoChip, labelBox, lanePaint, shortType } from "./paint";
import { fkTargetsOf, relationsOf } from "./relations";
import type { ErModel } from "./types";
import { cx } from "./ui";

export type ActivateTarget =
  | { kind: "arch"; id: string }
  | { kind: "domain"; id: string }
  | { kind: "entity"; id: string }
  | { kind: "table"; id: string };

interface CanvasCtx {
  layout: ErLayout;
  dark: boolean;
  hover: string | null;
  setHover: (k: string | null) => void;
  related: { nodes: Set<string>; edges: Set<string> } | null;
  focusKeys: Set<string> | null;
  activate: (t: ActivateTarget, rect: Rect) => void;
  fk: Map<string, string[]>;
  still: boolean;
  laneHue: (id: string) => { hue: number; sat: number };
}
const Ctx = createContext<CanvasCtx | null>(null);
const useCanvas = () => useContext(Ctx)!;

const fmt = (n: number) => n.toLocaleString("en-US");
const toXy = (r: Rect) => ({ x: r.x, y: r.y, width: r.w, height: r.h });

function useDim(key: string): number {
  const { hover, related, focusKeys } = useCanvas();
  if (hover && related) return related.nodes.has(key) ? 1 : 0.22;
  if (focusKeys) return focusKeys.has(key) ? 1 : 0.3;
  return 1;
}

function useActivation(key: string, target: ActivateTarget, rect: Rect, label: string) {
  const { setHover, activate } = useCanvas();
  return {
    role: "button" as const,
    tabIndex: 0,
    "aria-label": label,
    onMouseEnter: () => setHover(key),
    onMouseLeave: () => setHover(null),
    onFocus: () => setHover(key),
    onBlur: () => setHover(null),
    onClick: () => activate(target, rect),
    onKeyDown: (e: KeyboardEvent) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); activate(target, rect); } },
  };
}

function ProductBadge({ product, size = 14 }: { product: string; size?: number }) {
  const p = PRODUCTS[product];
  if (!p) return null;
  return (
    <span data-testid={`erd-logo-${product}`} title={p.role}
      className="inline-flex items-center gap-1.5 rounded-full border border-border bg-card/90 py-0.5 pl-0.5 pr-2 text-[11px] font-semibold text-foreground">
      <LogoChip name={product} size={size} label={p.label} className="rounded-full" />
      {p.label}
    </span>
  );
}

// ── frame nodes ─────────────────────────────────────────────────────────────────────────────────────────────
const BoundaryNode = memo(function BoundaryNode() {
  const { dark, layout } = useCanvas();
  const f = FRAME.databricks(dark);
  return (
    <div className="relative h-full w-full rounded-[24px] border-2 border-dashed" style={{ borderColor: f.stroke, background: f.fill }}>
      <div className="absolute left-6 top-4 flex items-center gap-2.5">
        <LogoChip name="databricks" size={20} label="Databricks" />
        <span className="text-[16px] font-bold tracking-tight" style={{ color: f.text }}>{layout.boundaryTitle}</span>
        <span className="text-[13px] font-medium text-muted-foreground">{layout.boundaryNote}</span>
      </div>
    </div>
  );
});

const LaneNode = memo(function LaneNode({ data }: NodeProps<Node<{ box: LaneBox }>>) {
  const { dark } = useCanvas();
  const { box } = data;
  const p = lanePaint(box.lane.hue, box.lane.sat, dark);
  const op = useDim(box.key);
  return (
    <div data-testid={`erd-lane-${box.lane.id}`} className="relative h-full w-full rounded-2xl border transition-opacity duration-300"
      style={{ background: p.bg, borderColor: p.border, opacity: Math.max(op, 0.55) }}>
      <div className="absolute inset-y-0 left-0 flex flex-col gap-1 overflow-hidden border-r px-4 py-3" style={{ width: box.headW, borderColor: p.border }}>
        <span className="text-[16px] font-bold leading-tight tracking-tight" style={{ color: p.title }}>{box.lane.title}</span>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
          <span className="rounded-full px-2 py-px text-[10px] font-semibold uppercase tracking-[0.1em]" style={{ color: p.title, boxShadow: `inset 0 0 0 1px ${p.border}` }}>{box.lane.tag}</span>
          <span className="font-mono text-[11px] text-muted-foreground">{box.tableCount} tables{box.rows !== null ? ` · ${fmt(box.rows)} rows` : ""}</span>
        </div>
        <div className="truncate font-mono text-[10.5px] text-muted-foreground" title={box.lane.storage}>{box.lane.storage}</div>
        {box.h >= 210 && <p className="line-clamp-3 text-[11.5px] leading-snug text-muted-foreground" title={box.lane.meaning}>{box.lane.meaning}</p>}
        <div className="mt-auto flex flex-wrap gap-1 pt-1">{box.lane.products.map((k) => <ProductBadge key={k} product={k} size={12} />)}</div>
      </div>
    </div>
  );
});

const CellNode = memo(function CellNode({ data }: NodeProps<Node<{ box: CellBox }>>) {
  const { dark } = useCanvas();
  const { box } = data;
  const op = useDim(box.key);
  const act = useActivation(box.key, { kind: "domain", id: box.domain.id }, box, `${box.domain.name}: focus this domain`);
  return (
    <div {...act} data-testid={`erd-cell-${box.domain.id}-${box.lane}`} title={box.domain.summary}
      className="flex h-full w-full cursor-pointer items-center gap-1.5 truncate text-[11px] font-bold uppercase tracking-[0.1em] outline-none transition-opacity duration-300 hover:underline"
      style={{ color: FRAME.domain(dark).text, opacity: op }}>
      <span aria-hidden className="h-2 w-2 shrink-0 rounded-[3px]" style={{ background: FRAME.domain(dark).accent }} />
      <span className="truncate">{box.domain.name}</span>
    </div>
  );
});

const PanelNode = memo(function PanelNode({ data }: NodeProps<Node<{ box: PanelBox }>>) {
  const { dark } = useCanvas();
  const f = FRAME.external(dark);
  return (
    <div data-testid="erd-panel" className="relative h-full w-full rounded-2xl border-2" style={{ borderColor: f.stroke, background: f.fill }}>
      <div className="px-4 pt-3">
        <div className="flex items-center gap-2">
          <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: f.text }} />
          <span className="truncate text-[13.5px] font-bold" style={{ color: f.text }}>{data.box.title}</span>
        </div>
        <div className="mt-0.5 pl-[18px] text-[11.5px] leading-snug text-muted-foreground">{data.box.subtitle}</div>
      </div>
    </div>
  );
});

function SystemMark({ logo, mono, size, label }: { logo: string | null; mono: string; size: number; label: string }) {
  const { dark } = useCanvas();
  if (logo) return <LogoChip name={logo} size={size - 6} label={label} />;
  const f = FRAME.external(dark);
  return (
    <span className="grid shrink-0 place-items-center rounded-full text-[10px] font-bold" aria-hidden
      style={{ width: size, height: size, color: f.text, background: f.fill, boxShadow: `inset 0 0 0 1px ${f.stroke}` }}>{mono}</span>
  );
}

const ExternalNode = memo(function ExternalNode({ data }: NodeProps<Node<{ box: ExternalBox }>>) {
  const { dark } = useCanvas();
  const { box } = data;
  const n = box.node;
  const op = useDim(box.key);
  const act = useActivation(box.key, { kind: "arch", id: n.id }, box, `${n.label}: open details`);
  return (
    <div {...act} data-testid={`erd-ext-${n.id}`} title={`${n.label} · ${n.sub}`}
      className="flex h-full w-full cursor-pointer items-center gap-2.5 rounded-xl border border-border bg-card px-2.5 shadow-sm outline-none transition-opacity duration-300"
      style={{ borderLeft: `3px solid ${FRAME.external(dark).text}`, opacity: op }}>
      <SystemMark logo={n.logo} mono={n.mono} size={26} label={n.label} />
      <div className="min-w-0">
        <div className="truncate text-[12.5px] font-semibold leading-tight">{n.label}</div>
        <div className="truncate text-[10.5px] text-muted-foreground">{n.sub}</div>
      </div>
    </div>
  );
});

// ── content nodes ───────────────────────────────────────────────────────────────────────────────────────────
const ArchNode = memo(function ArchNode({ data }: NodeProps<Node<{ box: ArchBox }>>) {
  const { dark, laneHue } = useCanvas();
  const { box } = data;
  const n = box.node;
  const op = useDim(box.key);
  const act = useActivation(box.key, { kind: "arch", id: n.id }, box, n.lane ? `${n.label}: zoom into its domains` : `${n.label}: open details`);
  if (n.zone === "outside") {
    const wb = n.facts.find((f) => f.label === "Write-back")?.value;
    return (
      <div {...act} data-testid={`erd-arch-${n.id}`}
        className="flex h-full w-full cursor-pointer items-center gap-3 rounded-xl border border-border bg-card px-3 shadow-sm outline-none transition-opacity duration-300"
        style={{ borderLeft: `4px solid ${FRAME.external(dark).text}`, opacity: op }}>
        <SystemMark logo={n.logo} mono={n.mono} size={34} label={n.label} />
        <div className="min-w-0 flex-1">
          <div className="truncate text-[15px] font-bold leading-tight">{n.label}</div>
          <div className="truncate text-[12px] text-muted-foreground">{n.sub}</div>
          {wb && <div className="mt-1 max-w-full truncate whitespace-nowrap rounded bg-muted px-1.5 text-[10px] font-semibold text-muted-foreground" title={`Write-back: ${wb}`}>write-back: {wb.toLowerCase()}</div>}
        </div>
      </div>
    );
  }
  const tint = n.lane ? laneHue(n.lane) : null;
  return (
    <div {...act} data-testid={`erd-arch-${n.id}`}
      className="group relative flex h-full w-full cursor-pointer flex-col overflow-hidden rounded-2xl border border-border bg-card shadow-sm outline-none transition-[opacity,box-shadow] duration-300 hover:shadow-md"
      style={{ opacity: op }}>
      <div aria-hidden className="h-1.5 shrink-0" style={{ background: tint ? lanePaint(tint.hue, tint.sat, dark).accent : FRAME.domain(dark).accent }} />
      <div className="flex min-h-0 flex-1 flex-col px-4 pt-2.5">
        <div className="flex items-center gap-2">
          {n.products.slice(0, 2).map((k) => <LogoChip key={k} name={k} size={15} label={PRODUCTS[k]?.label ?? k} />)}
          <span className="min-w-0 truncate text-[16.5px] font-bold tracking-tight">{n.label}</span>
        </div>
        {n.sub && <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">{n.sub}</div>}
        <p className="mt-1 line-clamp-3 text-[12.5px] leading-snug text-muted-foreground">{n.summary}</p>
        <div className="mt-auto flex items-center gap-2 pb-2 pt-1 font-mono text-[10.5px] text-muted-foreground">
          {n.tables !== null && <span>{n.tables} tables{n.rows !== null ? ` · ${fmt(n.rows)} rows` : ""}</span>}
          {tint && <span className="ml-auto inline-flex items-center gap-1 font-sans font-semibold text-primary opacity-80 group-hover:opacity-100"><ZoomIn size={12} aria-hidden /> domains</span>}
        </div>
      </div>
    </div>
  );
});

const DomainNode = memo(function DomainNode({ data }: NodeProps<Node<{ box: DomainBox }>>) {
  const { dark } = useCanvas();
  const { box } = data;
  const op = useDim(box.key);
  const act = useActivation(box.key, { kind: "domain", id: box.domain.id }, box, `${box.domain.name}: zoom into its entities`);
  const tall = box.rowTo > box.rowFrom;
  return (
    <div {...act} data-testid={`erd-domain-${box.domain.id}`}
      className="group relative flex h-full w-full cursor-pointer flex-col overflow-hidden rounded-2xl border border-border bg-card shadow-sm outline-none transition-[opacity,box-shadow] duration-300 hover:shadow-md"
      style={{ opacity: op }}>
      <div aria-hidden className="h-1.5 shrink-0" style={{ background: FRAME.domain(dark).accent }} />
      <div className="flex min-h-0 flex-1 flex-col px-4 pt-2.5">
        <div className="flex items-start gap-2">
          <span className="min-w-0 flex-1 text-[16px] font-bold leading-tight tracking-tight">{box.domain.name}</span>
          <span className="flex shrink-0 gap-1 pt-0.5">{box.products.map((k) => <LogoChip key={k} name={k} size={13} label={PRODUCTS[k]?.label ?? k} />)}</span>
        </div>
        <p className={cx("mt-1 text-[12.5px] leading-snug text-muted-foreground", tall ? "line-clamp-4" : "line-clamp-2")}>{box.domain.summary}</p>
        <ul className="mt-1.5 grid gap-1">
          {box.segments.map((s) => {
            const p = lanePaint(s.lane.hue, s.lane.sat, dark);
            return (
              <li key={s.lane.id} className="text-[12px] leading-snug">
                <span className="mr-1.5 inline-flex items-center gap-1 rounded px-1.5 font-semibold" style={{ color: p.title, background: p.bg, boxShadow: `inset 0 0 0 1px ${p.border}` }}>
                  {s.lane.title} · {s.tables.length}
                </span>
                <span className={cx("text-foreground/85", tall ? "line-clamp-3" : "line-clamp-1")}>{s.tables.map((t) => t.label).join(" · ")}</span>
              </li>
            );
          })}
        </ul>
        <div className="mt-auto flex items-center gap-2 pb-2 pt-1 font-mono text-[10.5px] text-muted-foreground">
          <span>{box.tables.length} tables{box.rows !== null ? ` · ${fmt(box.rows)} rows` : ""}</span>
          <span className="ml-auto inline-flex items-center gap-1 font-sans font-semibold text-primary opacity-70 group-hover:opacity-100"><ZoomIn size={12} aria-hidden /> entities</span>
        </div>
      </div>
    </div>
  );
});

const EntityNode = memo(function EntityNode({ data }: NodeProps<Node<{ box: TableBox }>>) {
  const { dark, hover } = useCanvas();
  const { box } = data;
  const t = box.table;
  const p = lanePaint(box.lane.hue, box.lane.sat, dark);
  const op = useDim(box.key);
  const act = useActivation(box.key, { kind: "entity", id: t.id }, box, `${t.label} (${t.name}): zoom into its columns`);
  const logo = t.store === "lakebase" ? "lakebase" : "unity-catalog";
  return (
    <div {...act} data-testid={`erd-table-${t.id}`} title={`${t.fullName}\n${t.comment}`}
      className="flex h-full w-full cursor-pointer items-stretch overflow-hidden rounded-xl border border-border bg-card shadow-sm outline-none transition-[opacity,box-shadow] duration-300"
      style={{ opacity: op, boxShadow: hover === box.key ? `0 0 0 2px ${p.accent}` : undefined }}>
      <span aria-hidden className="w-[5px] shrink-0" style={{ background: p.accent }} />
      <div className="min-w-0 flex-1 px-3 py-1.5">
        <div className="flex items-center gap-1.5">
          <span className="truncate text-[13px] font-semibold leading-tight">{t.label}</span>
          <span className="ml-auto shrink-0"><LogoChip name={logo} size={11} label={PRODUCTS[logo].label} /></span>
        </div>
        <div className="truncate font-mono text-[10.5px] text-muted-foreground">{t.name}</div>
        <div className="mt-0.5 truncate text-[10.5px] leading-snug text-muted-foreground">{t.comment}</div>
      </div>
    </div>
  );
});

const TableNode = memo(function TableNode({ data }: NodeProps<Node<{ box: TableBox }>>) {
  const { dark, fk, hover } = useCanvas();
  const { box } = data;
  const t = box.table;
  const p = lanePaint(box.lane.hue, box.lane.sat, dark);
  const op = useDim(box.key);
  const act = useActivation(box.key, { kind: "table", id: t.id }, box, `${t.name}: ${t.label}. Open details`);
  const D = DIMS.column;
  const focus = hover === box.key;
  const logo = t.store === "lakebase" ? "lakebase" : "unity-catalog";
  return (
    <div {...act} data-testid={`erd-table-${t.id}`}
      className="h-full w-full cursor-pointer overflow-hidden rounded-xl border border-border bg-card shadow-sm outline-none transition-[opacity,box-shadow] duration-300"
      style={{ opacity: op, boxShadow: focus ? `0 0 0 2px ${p.accent}` : undefined }}>
      <div className="flex items-start gap-1.5 px-2.5 pt-1.5 text-white" style={{ height: D.headerH, background: p.header }}>
        <div className="min-w-0 flex-1">
          <div className="truncate font-mono text-[12.5px] font-semibold leading-[17px]">{t.name}</div>
          <div className="mt-px flex items-center gap-1.5 text-[10px] leading-[14px]">
            <span className="rounded bg-white/25 px-1 font-bold">PK</span>
            <span className="truncate font-mono opacity-90">{t.primaryKey.join(", ") || "—"}</span>
            {t.rowCount !== null && <span className="ml-auto shrink-0 font-mono opacity-80">{fmt(t.rowCount)} rows</span>}
          </div>
        </div>
        <span className="shrink-0 pt-0.5"><LogoChip name={logo} size={12} label={PRODUCTS[logo].label} /></span>
      </div>
      <ul>
        {t.columns.map((c) => {
          const isFk = fk.has(`${t.id}.${c.name}`);
          return (
            <li key={c.name} className="flex items-center gap-1.5 border-b border-border/60 px-2.5 text-[11.5px]" style={{ height: D.rowH }}
              title={[c.comment, isFk ? `FK → ${fk.get(`${t.id}.${c.name}`)!.join(", ")}` : ""].filter(Boolean).join(" · ") || undefined}>
              <span className="grid w-3 shrink-0 place-items-center">
                {c.pk ? <KeyRound size={10} className="text-warning" aria-label="primary key" />
                  : isFk ? <Link2 size={10} style={{ color: p.accent }} aria-label="foreign key" /> : null}
              </span>
              <span className={cx("min-w-0 truncate font-mono", c.pk ? "font-semibold text-foreground" : "text-foreground/90")}>{c.name}</span>
              <span className="ml-auto shrink-0 font-mono text-[10px] text-muted-foreground">{shortType(c.type)}</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
});

// ── edges + labels (overlay SVGs) ──────────────────────────────────────────────────────────────────────────
function edgeStroke(e: EdgeGeom, dark: boolean): string {
  if (e.kind === "external") return FRAME.external(dark).link;
  if (e.kind === "domain") return dark ? "hsl(214 60% 66%)" : "hsl(229 60% 32%)";
  return lanePaint(e.hue, e.sat, dark).edge;
}

function edgeOpacity(e: EdgeGeom, ctx: CanvasCtx): number {
  const { hover, related, focusKeys } = ctx;
  if (hover && related) return related.edges.has(e.id) ? 1 : 0.06;
  if (focusKeys) return focusKeys.has(e.from) || focusKeys.has(e.to) ? 0.95 : 0.12;
  return e.kind === "external" ? 0.7 : e.kind === "fk" ? 0.75 : 0.88;
}

const EdgesNode = memo(function EdgesNode() {
  const ctx = useCanvas();
  const { layout, dark, still } = ctx;
  return (
    <svg data-testid="erd-edges" data-count={layout.edges.length} width={layout.width} height={layout.height} aria-hidden="true" className="pointer-events-none overflow-visible">
      {layout.edges.map((e, i) => {
        const stroke = edgeStroke(e, dark);
        const strong = !!ctx.related?.edges.has(e.id);
        const dur = Math.max(2.4, Math.min(7, e.length / 110));
        const big = e.kind === "domain" || e.kind === "arch";
        return (
          <g key={e.id} data-edge={e.id} data-kind={e.kind} opacity={edgeOpacity(e, ctx)} style={{ transition: "opacity .3s" }}>
            <path d={e.d} fill="none" stroke={stroke} strokeWidth={strong ? 2.6 : big ? 2 : 1.5} strokeDasharray={e.dashed ? "2 5" : undefined} strokeLinecap="round" />
            {e.markers.map((m, j) => <path key={j} d={m.d} fill={m.fill ? stroke : "none"} stroke={stroke} strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" />)}
            {still ? <circle cx={e.mid.x} cy={e.mid.y} r={big ? 3.6 : 2.8} fill={stroke} /> : (
              <circle r={big ? 3.6 : 2.8} fill={stroke}>
                <animateMotion dur={`${dur.toFixed(2)}s`} repeatCount="indefinite" path={e.d} begin={`-${((i * 0.61) % dur).toFixed(2)}s`} />
              </circle>
            )}
          </g>
        );
      })}
    </svg>
  );
});

const LabelsNode = memo(function LabelsNode() {
  const ctx = useCanvas();
  const { layout, dark } = ctx;
  const card = dark ? "hsl(228 48% 11%)" : "hsl(0 0% 100%)";
  const text = dark ? "hsl(213 30% 84%)" : "hsl(206 43% 22%)";
  return (
    <svg data-testid="erd-edge-labels" width={layout.width} height={layout.height} aria-hidden="true" className="pointer-events-none overflow-visible">
      {layout.edges.map((e) => {
        const strong = !!ctx.related?.edges.has(e.id);
        const stroke = edgeStroke(e, dark);
        if (!e.label || !(e.showLabel || strong)) {
          if (layout.level !== "domain" || e.count < 2) return null;
          return (
            <g key={e.id} transform={`translate(${e.labelAt.x},${e.labelAt.y})`} opacity={ctx.hover ? 0.08 : edgeOpacity(e, ctx) > 0.5 ? 1 : 0.2} style={{ transition: "opacity .3s" }}>
              <circle r={9} fill={card} stroke={stroke} strokeOpacity={0.6} />
              <text textAnchor="middle" y={3.6} fontSize={10} fontWeight={700} fill={text} style={{ fontFamily: "var(--font-sans)" }}>{e.count}</text>
            </g>
          );
        }
        if (!strong && ctx.focusKeys && !(ctx.focusKeys.has(e.from) || ctx.focusKeys.has(e.to))) return null;
        const { lines, w, h, font } = labelBox(e.label, layout.level);
        const op = ctx.hover ? (strong ? 1 : 0.08) : edgeOpacity(e, ctx) > 0.5 ? 1 : 0.2;
        return (
          <g key={e.id} transform={`translate(${e.labelAt.x},${e.labelAt.y})`} opacity={op} style={{ transition: "opacity .3s" }}>
            <rect x={-w / 2} y={-h / 2} width={w} height={h} rx={Math.min(9, h / 2)} fill={card} stroke={stroke} strokeOpacity={strong ? 0.9 : 0.45} />
            {lines.map((ln, i) => (
              <text key={i} textAnchor="middle" y={-h / 2 + 3 + font + i * (font + 2)} fontSize={font} fontWeight={600} fill={text} style={{ fontFamily: "var(--font-sans)" }}>{ln}</text>
            ))}
          </g>
        );
      })}
    </svg>
  );
});

const nodeTypes = {
  boundary: BoundaryNode, lane: LaneNode, cell: CellNode, panel: PanelNode, external: ExternalNode, arch: ArchNode,
  domain: DomainNode, entity: EntityNode, table: TableNode, edges: EdgesNode, labels: LabelsNode,
};

/** xyflow gives nodes `pointer-events: none` unless selectable; interactive nodes opt back in explicitly. */
function frameNode(id: string, type: string, r: Rect, zIndex: number, data: Record<string, unknown> = {}, interactive = true): Node {
  return {
    id, type, position: { x: r.x, y: r.y }, width: r.w, height: r.h, data, zIndex,
    draggable: false, selectable: false, connectable: false, focusable: false,
    style: { width: r.w, height: r.h, pointerEvents: interactive ? "all" : "none" },
  };
}

export function toNodes(layout: ErLayout): Node[] {
  const out: Node[] = [frameNode("boundary", "boundary", layout.boundary, 0, {}, false)];
  for (const l of layout.lanes) out.push(frameNode(l.key, "lane", l, 1, { box: l }));
  if (layout.panel) out.push(frameNode("panel", "panel", layout.panel, 1, { box: layout.panel }, false));
  out.push(frameNode("edges", "edges", { x: 0, y: 0, w: layout.width, h: layout.height }, 2, {}, false));
  for (const c of layout.cells) out.push(frameNode(c.key, "cell", c, 3, { box: c }));
  for (const a of layout.arch) out.push(frameNode(a.key, "arch", a, 3, { box: a }));
  for (const d of layout.domains) out.push(frameNode(d.key, "domain", d, 3, { box: d }));
  for (const t of layout.tables) out.push(frameNode(t.key, t.detail === "column" ? "table" : "entity", t, 3, { box: t }));
  for (const x of layout.externals) out.push(frameNode(x.key, "external", x, 3, { box: x }));
  out.push(frameNode("labels", "labels", { x: 0, y: 0, w: layout.width, h: layout.height }, 4, {}, false));
  return out;
}

export interface ErCanvasProps {
  layout: ErLayout;
  model: ErModel;
  dark: boolean;
  height: number | string;
  focusKeys: Set<string> | null;
  focusRect: Rect | null;
  focusLabel?: string;
  onActivate: (t: ActivateTarget) => void;
  /** Increment to fit the whole level on screen again. */
  fitTick: number;
}

function Inner({ layout, model, dark, height, focusKeys, focusRect, focusLabel, onActivate, fitTick }: ErCanvasProps) {
  const rf = useReactFlow();
  const [hover, setHover] = useState<string | null>(null);
  const still = !!useReducedMotion();
  const laneHue = useCallback((id: string) => {
    const l = model.lanes.find((x) => x.id === id);
    return l ? { hue: l.hue, sat: l.sat } : { hue: 229, sat: 40 };
  }, [model]);
  const nodes = useMemo(() => toNodes(layout), [layout]);
  const fk = useMemo(() => fkTargetsOf(relationsOf(model)), [model]);
  const related = useMemo(() => (hover ? neighbours(layout, hover) : null), [hover, layout]);
  const pending = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    return () => { if (pending.current) clearTimeout(pending.current); };
  }, []);

  // zoom toward what was clicked, then hand over to the next level (a real zoom, not a page swap)
  const activate = useCallback((t: ActivateTarget, rect: Rect) => {
    const drills = t.kind === "domain" || t.kind === "entity" || (t.kind === "arch" && !!model.architecture.nodes.find((n) => n.id === t.id)?.lane);
    if (!drills || still || layout.level === "column") { onActivate(t); return; }
    void rf.fitBounds(toXy(rect), { padding: 0.35, duration: 320 });
    if (pending.current) clearTimeout(pending.current);
    pending.current = setTimeout(() => onActivate(t), 300);
  }, [rf, onActivate, still, layout.level, model]);

  const ctx = useMemo<CanvasCtx>(() => ({ layout, dark, hover, setHover, related, focusKeys, activate, fk, still, laneHue }),
    [layout, dark, hover, related, focusKeys, activate, fk, still, laneHue]);

  // Every fit is an explicit rectangle from the layout (no dependency on node measurement): the focus, else the
  // whole level. The first fit after a level change is instant (the level cross-fade is the animation); later focus
  // changes within a level glide.
  const sized = useStore((st) => st.width > 0 && st.height > 0);
  const whole = useMemo(() => ({ x: 0, y: 0, w: layout.width, h: layout.height }), [layout]);
  const first = useRef(true);
  const rectKey = focusRect ? `${focusRect.x},${focusRect.y},${focusRect.w},${focusRect.h}` : "all";
  useEffect(() => {
    if (!sized) return undefined;
    const id = requestAnimationFrame(() => {
      const duration = still || first.current ? 0 : 450;
      first.current = false;
      void rf.fitBounds(toXy(focusRect ?? whole), { padding: focusRect ? 0.05 : 0.03, duration });
    });
    return () => cancelAnimationFrame(id);
  }, [rf, sized, whole, rectKey, still]); // focusRect is keyed by value (rectKey)
  // Fit to screen reacts to new presses only: a canvas mounted after an earlier press (level change, zoom into a
  // domain or table) must keep its focus fit instead of replaying the old press and re-fitting the whole grid.
  const fitSeen = useRef(fitTick);
  useEffect(() => {
    if (!sized || fitTick === fitSeen.current) return undefined;
    fitSeen.current = fitTick;
    const id = requestAnimationFrame(() => { void rf.fitBounds(toXy(whole), { padding: 0.03, duration: still ? 0 : 350 }); });
    return () => cancelAnimationFrame(id);
  }, [rf, fitTick, sized, whole, still]);

  return (
    <Ctx.Provider value={ctx}>
      <div data-testid="erd-canvas" data-level={layout.level} data-tables={layout.tables.length} data-domains={layout.domains.length}
        data-arch={layout.arch.length} data-edges={layout.edges.length} data-focus={focusLabel ?? ""}
        className="erd-canvas relative overflow-hidden rounded-xl border border-border bg-background" style={{ height }}>
        <ReactFlow colorMode={dark ? "dark" : "light"} nodes={nodes} edges={[]} nodeTypes={nodeTypes}
          minZoom={0.04} maxZoom={2.5} nodesDraggable={false} nodesConnectable={false} elementsSelectable={false} nodesFocusable={false}
          edgesFocusable={false} elevateNodesOnSelect={false} zoomOnDoubleClick={false} proOptions={{ hideAttribution: true }}
          aria-label="Data model diagram">
          <Background gap={24} size={1} color={dark ? "hsl(226 30% 20%)" : "hsl(210 18% 86%)"} />
          <Controls showInteractive={false} position="bottom-right" />
        </ReactFlow>
        {layout.level !== "column" && (
          <div className="pointer-events-none absolute bottom-3 left-3 inline-flex items-center gap-1.5 rounded-md border border-border bg-card/90 px-2 py-1 text-[11px] text-muted-foreground">
            <ArrowRight size={11} aria-hidden /> scroll or pinch to zoom · drag to pan · click to zoom in
          </div>
        )}
      </div>
    </Ctx.Provider>
  );
}

/** Default export: the lazy chunk. */
export default function ErCanvas(props: ErCanvasProps) {
  return (
    <ReactFlowProvider>
      <Inner {...props} />
    </ReactFlowProvider>
  );
}
