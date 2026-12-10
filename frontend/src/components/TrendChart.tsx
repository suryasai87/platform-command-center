import { Area, CartesianGrid, ComposedChart, Legend, Line, ReferenceArea, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { shortDate } from "../lib/format";
import { AXIS, GRID, SERIES, TOOLTIP } from "./chartTheme";

export interface TrendSeries {
  key: string;
  label: string;
  color?: string;
  /** area (default for the first series when kind="area") or line */
  kind?: "line" | "area";
  dashed?: boolean;
}

/** Line / area trend with an optional benchmark band (e.g. a budget band) and reference lines. */
export function TrendChart<T extends object>({ data, x = "date", series, kind = "line", band, refLines = [], yFormat = (v) => String(v), xFormat = shortDate, height = 260, yDomain, legend, markers = [] }: {
  data: T[];
  x?: string;
  series: TrendSeries[];
  kind?: "line" | "area";
  band?: { low: number; high: number; label?: string };
  refLines?: { y: number; label: string; color?: string }[];
  yFormat?: (v: number) => string;
  xFormat?: (v: string) => string;
  height?: number;
  yDomain?: [number | "auto" | "dataMin" | "dataMax", number | "auto" | "dataMin" | "dataMax"];
  legend?: boolean;
  /** vertical markers on the x axis (e.g. a remediation executed on a date) */
  markers?: { x: string; label: string; color?: string }[];
}) {
  return (
    <div style={{ width: "100%", height }} data-testid="trend-chart">
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={data} margin={{ top: 10, right: 16, bottom: 4, left: 4 }}>
          <defs>
            {series.map((s, i) => (
              <linearGradient key={s.key} id={`tc-${s.key}`} x1="0" x2="0" y1="0" y2="1">
                <stop offset="0%" stopColor={s.color ?? SERIES[i % SERIES.length]} stopOpacity={0.3} />
                <stop offset="100%" stopColor={s.color ?? SERIES[i % SERIES.length]} stopOpacity={0} />
              </linearGradient>
            ))}
          </defs>
          <CartesianGrid {...GRID} />
          {band && (
            <ReferenceArea y1={band.low} y2={band.high} fill="hsl(var(--muted-foreground))" fillOpacity={0.09} stroke="none" ifOverflow="extendDomain"
              label={band.label ? { value: band.label, position: "insideTopLeft", fill: "hsl(var(--muted-foreground))", fontSize: 10 } : undefined} />
          )}
          <XAxis dataKey={x} {...AXIS} tickFormatter={(v) => xFormat(String(v))} minTickGap={24} />
          <YAxis {...AXIS} width={48} tickFormatter={(v) => yFormat(Number(v))} domain={yDomain ?? ["auto", "auto"]} />
          <Tooltip {...TOOLTIP} labelFormatter={(v) => xFormat(String(v))} formatter={(v) => (typeof v === "number" ? yFormat(v) : String(v ?? "—"))} />
          {legend && <Legend wrapperStyle={{ fontSize: 11 }} iconType="plainline" />}
          {refLines.map((r) => (
            <ReferenceLine key={r.label} y={r.y} stroke={r.color ?? "hsl(var(--success))"} strokeDasharray="6 4" ifOverflow="extendDomain"
              label={{ value: r.label, position: "insideTopRight", fill: r.color ?? "hsl(var(--success))", fontSize: 10 }} />
          ))}
          {markers.map((m) => (
            <ReferenceLine key={`${m.x}-${m.label}`} x={m.x} stroke={m.color ?? "hsl(var(--violet))"} strokeDasharray="4 4" ifOverflow="extendDomain"
              label={{ value: m.label, position: "insideTopLeft", fill: m.color ?? "hsl(var(--violet))", fontSize: 10 }} />
          ))}
          {series.map((s, i) => {
            const color = s.color ?? SERIES[i % SERIES.length];
            const k = s.kind ?? (kind === "area" && i === 0 ? "area" : "line");
            return k === "area" ? (
              <Area key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={color} strokeWidth={2} fill={`url(#tc-${s.key})`}
                dot={false} connectNulls isAnimationActive={false} />
            ) : (
              <Line key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={color} strokeWidth={s.dashed ? 1.5 : 2}
                strokeDasharray={s.dashed ? "5 4" : undefined} dot={false} connectNulls isAnimationActive={false} />
            );
          })}
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}
