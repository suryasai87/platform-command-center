import { motion } from "framer-motion";
import { ReactNode } from "react";
import { useElementWidth } from "../hooks/useElementWidth";

// Animated dots-between-boxes flow diagram (Databricks "Unity AI Gateway" GIF look), from the
// how-it-works-flow skill. Nodes = glass cards; edges = bezier lanes with a translucent base stroke,
// an animated dashed "flow" stroke (`@keyframes dash-flow` in index.css) and N dots riding the path
// via SVG <animateMotion><mpath/>. Extensions for this app: lane columns with headers, per-edge
// anchor offsets (many edges into one tall box), node bodies, a spotlight (`highlight`) that dims
// everything else, an optional dashed zone outline, and scale-to-fit so wide diagrams never clip.

export interface FlowNode {
  id: string;
  x: number;
  y: number;
  w?: number;
  h?: number;
  step?: number;
  title: string;
  subtitle?: string;
  icon?: ReactNode;
  accent?: string; // css color, e.g. "hsl(var(--primary))"
  /** custom body rendered under the title row */
  body?: ReactNode;
}

type Side = "right" | "bottom" | "top" | "left";

export interface FlowEdge {
  from: string;
  to: string;
  fromSide?: Side;
  toSide?: Side;
  /** position along the side, 0–1 (default 0.5) */
  fromAt?: number;
  toAt?: number;
  color?: string;
  dashed?: boolean;
  label?: string;
  dots?: number;
}

/** A coloured column (stage) behind the nodes, with a header label. */
export interface FlowLane {
  x: number;
  w: number;
  label: string;
  color: string;
  hint?: string;
}

/** Dashed outline drawn behind spotlighted nodes: a polygon (points) with a label pinned at its first point. */
export interface FlowZone {
  points: Array<[number, number]>;
  label: string;
  color: string;
}

const DEFAULT_W = 190;
const DEFAULT_H = 92;

function anchor(n: FlowNode, side: Side, at = 0.5): [number, number] {
  const w = n.w ?? DEFAULT_W;
  const h = n.h ?? DEFAULT_H;
  switch (side) {
    case "right":
      return [n.x + w, n.y + h * at];
    case "left":
      return [n.x, n.y + h * at];
    case "top":
      return [n.x + w * at, n.y];
    case "bottom":
    default:
      return [n.x + w * at, n.y + h];
  }
}

function bezierPts(p1: [number, number], p2: [number, number], vertical: boolean): [number, number][] {
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (vertical) {
    const dy = (y2 - y1) * 0.5;
    return [p1, [x1, y1 + dy], [x2, y2 - dy], p2];
  }
  const dx = (x2 - x1) * 0.5;
  return [p1, [x1 + dx, y1], [x2 - dx, y2], p2];
}

export default function FlowDiagram({
  nodes,
  edges,
  width = 1120,
  height = 600,
  lanes = [],
  highlight,
  zone,
  badge,
  fit = true,
}: {
  nodes: FlowNode[];
  edges: FlowEdge[];
  width?: number;
  height?: number;
  lanes?: FlowLane[];
  /** node ids to spotlight — every other node / edge is dimmed */
  highlight?: string[];
  zone?: FlowZone;
  /** small tag shown on spotlighted nodes */
  badge?: string;
  /** scale down to the container width (never up) */
  fit?: boolean;
}) {
  const [ref, containerW] = useElementWidth<HTMLDivElement>(width);
  const scale = fit ? Math.min(1, containerW / width) : 1;
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const hl = highlight ? new Set(highlight) : null;

  const paths = edges
    .filter((e) => byId[e.from] && byId[e.to])
    .map((e, i) => {
      const fromSide = e.fromSide ?? "right";
      const toSide = e.toSide ?? "left";
      const p1 = anchor(byId[e.from], fromSide, e.fromAt);
      const p2 = anchor(byId[e.to], toSide, e.toAt);
      const vertical = fromSide === "bottom" || fromSide === "top" || toSide === "top" || toSide === "bottom";
      const [a, b, c, d] = bezierPts(p1, p2, vertical);
      const path = `M ${a[0]} ${a[1]} C ${b[0]} ${b[1]}, ${c[0]} ${c[1]}, ${d[0]} ${d[1]}`;
      // exact point at t = 0.5 on the cubic: (P0 + 3P1 + 3P2 + P3) / 8
      const mid: [number, number] = [(a[0] + 3 * b[0] + 3 * c[0] + d[0]) / 8, (a[1] + 3 * b[1] + 3 * c[1] + d[1]) / 8];
      return { id: `${e.from}-${e.to}-${i}`, d: path, e, mid, lit: !hl || (hl.has(e.from) && hl.has(e.to)) };
    });

  return (
    <div ref={ref} className={fit ? "w-full" : "overflow-x-auto"} data-testid="flow-diagram">
      <div style={{ width: fit ? "100%" : width, height: height * scale, position: "relative" }}>
        <div className="absolute top-0" style={{
          width, height, transform: scale < 1 ? `scale(${scale})` : undefined, transformOrigin: "top left",
          left: fit && scale === 1 ? Math.max(0, (containerW - width) / 2) : 0,
        }}>
          {/* lanes */}
          {lanes.map((l) => (
            <div key={l.label} className="absolute top-0 rounded-xl" data-testid="flow-lane"
              style={{ left: l.x, width: l.w, height, background: `linear-gradient(180deg, color-mix(in srgb, ${l.color} 9%, transparent), color-mix(in srgb, ${l.color} 2%, transparent))`, border: `1px solid color-mix(in srgb, ${l.color} 18%, transparent)`, opacity: hl ? 0.55 : 1, transition: "opacity .4s" }}>
              <div className="px-3 pt-2 text-[11px] font-extrabold uppercase tracking-[0.14em]" style={{ color: l.color }}>{l.label}</div>
              {l.hint && <div className="px-3 text-[10px] text-muted-foreground">{l.hint}</div>}
            </div>
          ))}

          {zone && (
            <>
              <svg width={width} height={height} className="pointer-events-none absolute inset-0" style={{ overflow: "visible" }} data-testid="flow-zone">
                <motion.polygon initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.4 }}
                  points={zone.points.map((p) => p.join(",")).join(" ")} fill={`color-mix(in srgb, ${zone.color} 8%, transparent)`}
                  stroke={zone.color} strokeWidth={2} strokeDasharray="7 6" strokeLinejoin="round"
                  style={{ filter: `drop-shadow(0 0 18px color-mix(in srgb, ${zone.color} 35%, transparent))` }} />
              </svg>
              <span className="absolute -translate-y-1/2 whitespace-nowrap rounded-full px-2.5 py-0.5 text-[11px] font-bold"
                style={{ left: zone.points[0][0] + 14, top: zone.points[0][1], background: zone.color, color: "hsl(var(--background))" }}>{zone.label}</span>
            </>
          )}

          <svg width={width} height={height} className="absolute inset-0" style={{ overflow: "visible" }}>
            <defs>
              {paths.map((p) => (
                <path key={`def-${p.id}`} id={`path-${p.id}`} d={p.d} fill="none" />
              ))}
            </defs>

            {/* base connector strokes + animated flow dashes + riding dots */}
            {paths.map((p) => {
              const color = p.e.color ?? "hsl(var(--primary))";
              return (
                <g key={`edge-${p.id}`} data-testid="flow-edge" style={{ opacity: p.lit ? 1 : 0.14, transition: "opacity .4s" }}>
                  <path d={p.d} fill="none" stroke={color} strokeOpacity={0.22} strokeWidth={2.5} />
                  <path d={p.d} fill="none" stroke={color} strokeOpacity={0.9} strokeWidth={2.5} strokeLinecap="round"
                    strokeDasharray={p.e.dashed ? "2 10" : "10 240"} style={{ animation: "dash-flow 6s linear infinite" }} />
                  {Array.from({ length: p.e.dots ?? 2 }).map((_, di) => (
                    <circle key={di} r={4} fill={color}>
                      <animateMotion dur={`${3.2 + di * 0.6}s`} begin={`${di * 1.2}s`} repeatCount="indefinite" keyPoints="0;1" keyTimes="0;1" calcMode="linear">
                        <mpath href={`#path-${p.id}`} />
                      </animateMotion>
                    </circle>
                  ))}
                </g>
              );
            })}
          </svg>

          {/* edge labels */}
          {paths.map((p) => p.e.label && (
            <div key={`lbl-${p.id}`}
              className="absolute -translate-x-1/2 -translate-y-1/2 whitespace-nowrap rounded-full border border-border/70 bg-background/85 px-2 py-0.5 text-[10px] font-semibold text-muted-foreground backdrop-blur"
              style={{ left: p.mid[0], top: p.mid[1], opacity: p.lit ? 1 : 0.25, transition: "opacity .4s" }}>
              {p.e.label}
            </div>
          ))}

          {/* nodes */}
          {nodes.map((n, i) => {
            const accent = n.accent ?? "hsl(var(--primary))";
            const lit = !hl || hl.has(n.id);
            return (
              <motion.div key={n.id} data-testid="flow-node" data-node={n.id} data-lit={hl ? String(lit) : undefined}
                initial={{ opacity: 0, scale: 0.92, y: 8 }} animate={{ opacity: lit ? 1 : 0.28, scale: 1, y: 0 }}
                transition={{ delay: hl ? 0 : 0.12 + i * 0.04, duration: 0.4, ease: "easeOut" }}
                whileHover={{ y: -3 }}
                className="glass absolute flex flex-col gap-1 rounded-xl p-2.5 shadow-lg"
                style={{
                  left: n.x, top: n.y, width: n.w ?? DEFAULT_W, height: n.h ?? DEFAULT_H,
                  borderColor: `color-mix(in srgb, ${accent} ${hl && lit ? 90 : 45}%, transparent)`,
                  filter: lit ? undefined : "grayscale(0.7)",
                  boxShadow: hl && lit ? `0 0 0 2px color-mix(in srgb, ${accent} 55%, transparent), 0 0 28px color-mix(in srgb, ${accent} 40%, transparent)` : undefined,
                  transition: "filter .4s, box-shadow .4s, border-color .4s",
                }}>
                {hl && lit && badge && (
                  <span className="absolute -top-2.5 left-3 rounded-full px-2 py-px text-[9.5px] font-extrabold tracking-wide"
                    style={{ background: accent, color: "hsl(var(--background))" }}>{badge}</span>
                )}
                {n.step != null && (
                  <div className="absolute -right-2 -top-2 grid h-5 min-w-5 place-items-center rounded-full px-1 text-[10px] font-extrabold shadow ring-2 ring-background"
                    style={{ background: accent, color: "hsl(var(--background))" }} data-testid="flow-step">
                    {n.step}
                  </div>
                )}
                <div className="flex items-center gap-2">
                  {n.icon && (
                    <div className="grid h-6 w-6 shrink-0 place-items-center rounded-md" style={{ background: `color-mix(in srgb, ${accent} 18%, transparent)`, color: accent }}>
                      {n.icon}
                    </div>
                  )}
                  <div className="line-clamp-2 min-w-0 text-[12.5px] font-bold leading-tight" title={n.title}>{n.title}</div>
                </div>
                {n.subtitle && <div className="line-clamp-2 text-[10.5px] leading-snug text-muted-foreground" title={n.subtitle}>{n.subtitle}</div>}
                {n.body}
              </motion.div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
