import { Bar, BarChart as RBarChart, CartesianGrid, Cell, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { AXIS, GRID, SERIES, TOOLTIP } from "./chartTheme";

export interface BarSeries { key: string; label: string; color?: string; stack?: string }

/**
 * Theme-aware bar chart (recharts). `layout="horizontal"` = vertical bars over categories on x;
 * `layout="vertical"` = horizontal bars (ranked lists: top workspaces, top identities). `colorBy` colours each bar.
 */
export function BarChart<T extends object>({ data, x, series, layout = "horizontal", height = 260, yFormat = (v) => String(v),
  xFormat = (v) => v, legend, colorBy, onBarClick, categoryWidth = 140 }: {
  data: T[];
  /** category key */
  x: string;
  series: BarSeries[];
  layout?: "horizontal" | "vertical";
  height?: number;
  yFormat?: (v: number) => string;
  xFormat?: (v: string) => string;
  legend?: boolean;
  /** per-bar colour (single-series charts) */
  colorBy?: (row: T, index: number) => string;
  onBarClick?: (row: T) => void;
  /** y-axis width for `layout="vertical"` labels */
  categoryWidth?: number;
}) {
  const vertical = layout === "vertical";
  return (
    <div style={{ width: "100%", height }} data-testid="bar-chart">
      <ResponsiveContainer width="100%" height="100%">
        <RBarChart data={data} layout={vertical ? "vertical" : "horizontal"} margin={{ top: 8, right: 16, bottom: 4, left: 4 }}>
          <CartesianGrid {...GRID} vertical={vertical} horizontal={!vertical} />
          {vertical ? (
            <>
              <XAxis type="number" {...AXIS} tickFormatter={(v) => yFormat(Number(v))} />
              <YAxis type="category" dataKey={x} {...AXIS} width={categoryWidth} tickFormatter={(v) => xFormat(String(v))} />
            </>
          ) : (
            <>
              <XAxis dataKey={x} {...AXIS} tickFormatter={(v) => xFormat(String(v))} minTickGap={12} />
              <YAxis {...AXIS} width={52} tickFormatter={(v) => yFormat(Number(v))} />
            </>
          )}
          <Tooltip {...TOOLTIP} cursor={{ fill: "hsl(var(--muted-foreground) / 0.08)" }} labelFormatter={(v) => xFormat(String(v))}
            formatter={(v) => (typeof v === "number" ? yFormat(v) : String(v ?? "—"))} />
          {legend && <Legend wrapperStyle={{ fontSize: 11 }} />}
          {series.map((s, i) => (
            <Bar key={s.key} dataKey={s.key} name={s.label} stackId={s.stack} fill={s.color ?? SERIES[i % SERIES.length]}
              radius={s.stack ? 0 : vertical ? [0, 4, 4, 0] : [4, 4, 0, 0]} isAnimationActive={false}
              onClick={onBarClick ? (d: unknown) => onBarClick((d as { payload: T }).payload) : undefined}
              cursor={onBarClick ? "pointer" : undefined}>
              {colorBy && series.length === 1 && data.map((row, idx) => <Cell key={idx} fill={colorBy(row, idx)} />)}
            </Bar>
          ))}
        </RBarChart>
      </ResponsiveContainer>
    </div>
  );
}
