import { useId } from "react";

/** Tiny inline trend line (SVG, no chart lib). Null points are skipped. */
export function Sparkline({ values, color = "hsl(var(--primary))", width = 120, height = 32, band, fill = true, label }: {
  values: (number | null | undefined)[];
  color?: string;
  width?: number;
  height?: number;
  /** optional horizontal reference band in value units, e.g. a p10–p90 forecast band */
  band?: { low: number; high: number };
  fill?: boolean;
  /** accessible label */
  label?: string;
}) {
  const gid = `spark-${useId().replace(/:/g, "")}`;
  const pts = values.map((v, i) => ({ i, v })).filter((p): p is { i: number; v: number } => typeof p.v === "number" && Number.isFinite(p.v));
  if (pts.length < 2) return <svg width={width} height={height} role="img" aria-label={label ?? "not enough points for a trend"} data-testid="sparkline" />;
  const all = pts.map((p) => p.v).concat(band ? [band.low, band.high] : []);
  let min = Math.min(...all);
  let max = Math.max(...all);
  if (max - min < 1e-9) { min -= 0.5; max += 0.5; }
  const pad = 2;
  const x = (i: number) => pad + (i / Math.max(values.length - 1, 1)) * (width - pad * 2);
  const y = (v: number) => pad + (1 - (v - min) / (max - min)) * (height - pad * 2);
  const d = pts.map((p, k) => `${k ? "L" : "M"}${x(p.i).toFixed(1)},${y(p.v).toFixed(1)}`).join(" ");
  const area = `${d} L${x(pts[pts.length - 1].i).toFixed(1)},${height - pad} L${x(pts[0].i).toFixed(1)},${height - pad} Z`;
  const last = pts[pts.length - 1];
  return (
    <svg width={width} height={height} role="img" aria-label={label ?? "trend"} data-testid="sparkline" className="overflow-visible">
      <defs>
        <linearGradient id={gid} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity={0.28} />
          <stop offset="100%" stopColor={color} stopOpacity={0} />
        </linearGradient>
      </defs>
      {band && <rect x={pad} width={width - pad * 2} y={y(band.high)} height={Math.max(1, y(band.low) - y(band.high))} fill="hsl(var(--muted-foreground))" opacity={0.1} />}
      {fill && <path d={area} fill={`url(#${gid})`} />}
      <path d={d} fill="none" stroke={color} strokeWidth={1.75} strokeLinejoin="round" strokeLinecap="round" />
      <circle cx={x(last.i)} cy={y(last.v)} r={2.5} fill={color} />
    </svg>
  );
}
