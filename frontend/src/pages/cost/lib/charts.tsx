// Cost charts (recharts, theme-aware). One y-axis per chart; categorical colours in fixed order with the tail folded
// into "Other"; a 1px surface stroke separates stacked fills; every chart has a legend (≥ 2 series) and a table twin
// on its page.
import { ReactNode, useMemo } from "react";
import {
  Area, Bar, BarChart as RBarChart, CartesianGrid, Cell, ComposedChart, Line, ReferenceArea, ReferenceLine, ResponsiveContainer,
  Tooltip, XAxis, YAxis,
} from "recharts";
import { AXIS, GRID, TOOLTIP } from "../../../components";
import { shortDate, usd } from "../../../lib/format";
import { BASIS_COLOR, isNum, MAX_SERIES } from "./costLib";
import { Legend, useChartPalette } from "./CostBits";

const money = (v: number) => usd(v, { compact: true });

interface TipRow { name: string; value: number; color: string }

function ChartTip({ active, label, rows, title, footer }: { active?: boolean; label?: ReactNode; rows: TipRow[]; title?: (l: string) => ReactNode; footer?: ReactNode }) {
  if (!active || !rows.length) return null;
  return (
    <div style={TOOLTIP.contentStyle} className="min-w-[180px] px-3 py-2">
      <div className="mb-1 text-ui-2xs font-semibold text-muted-foreground">{title ? title(String(label ?? "")) : String(label ?? "")}</div>
      <ul className="space-y-0.5">
        {rows.map((r) => (
          <li key={r.name} className="flex items-center justify-between gap-3 text-ui-xs">
            <span className="inline-flex min-w-0 items-center gap-1.5"><span className="h-2 w-2 shrink-0 rounded-sm" style={{ background: r.color }} /><span className="truncate">{r.name}</span></span>
            <span className="font-mono tabular-nums">{usd(r.value)}</span>
          </li>
        ))}
      </ul>
      {footer}
    </div>
  );
}

// ---------------------------------------------------------------- stacked series (explorer, hourly)
export interface StackKey { key: string; label: string }

/**
 * Stacked cost over time for the top keys (+ "Other"). `points` are long-format `{x, key, value}`; `keys` is the ranked
 * key list (rows order) — the first MAX_SERIES keep their own colour, the rest fold into Other.
 */
export function StackedCostChart({ points, keys, height = 280, xFormat = shortDate, testId = "stacked-chart", bars, legendExtra }: {
  points: { x: string; key: string; value: number | null | undefined }[];
  keys: StackKey[];
  height?: number;
  xFormat?: (v: string) => string;
  testId?: string;
  /** force bars (default: bars up to 45 x-points, stacked areas beyond) */
  bars?: boolean;
  legendExtra?: ReactNode;
}) {
  const { colors, other, surface } = useChartPalette();
  const { data, shown, hasOther, hasUnattributed } = useMemo(() => {
    // only keys that actually have points (the backend already folds its tail into "__other__")
    const present = new Set(points.filter((p) => isNum(p.value)).map((p) => p.key));
    const candidates = keys.filter((k) => present.has(k.key) && !k.key.startsWith("__"));
    const shownKeys = candidates.length > MAX_SERIES ? candidates.slice(0, MAX_SERIES - 1) : candidates;
    const set = new Set(shownKeys.map((k) => k.key));
    const byX = new Map<string, Record<string, number | string>>();
    let anyOther = false;
    for (const p of points) {
      if (!isNum(p.value)) continue;
      const row = byX.get(p.x) ?? { x: p.x };
      const slot = set.has(p.key) ? p.key : "__other";
      if (slot === "__other") anyOther = true;
      row[slot] = ((row[slot] as number) || 0) + p.value;
      byX.set(p.x, row);
    }
    const rows = [...byX.values()].sort((a, b) => String(a.x).localeCompare(String(b.x)));
    return { data: rows, shown: shownKeys, hasOther: anyOther, hasUnattributed: present.has("__unattributed__") };
  }, [points, keys]);

  const series = [
    ...shown.map((k, i) => ({ key: k.key, label: k.label, color: colors[i] })),
    ...(hasOther ? [{ key: "__other", label: hasUnattributed ? "Other + unattributed" : "Other", color: other }] : []),
  ];
  const useBars = bars ?? data.length <= 45;

  const tooltip = (
    <Tooltip cursor={{ fill: "hsl(var(--muted-foreground) / 0.08)" }}
      content={({ active, label, payload }) => {
        const rows: TipRow[] = (payload ?? [])
          .filter((p) => isNum(p.value) && (p.value as number) !== 0)
          .map((p) => ({ name: String(p.name), value: p.value as number, color: String(p.color ?? p.fill ?? other) }))
          .sort((a, b) => b.value - a.value);
        const total = rows.reduce((s, r) => s + r.value, 0);
        return <ChartTip active={active} label={label} rows={rows} title={(l) => xFormat(l)}
          footer={<div className="mt-1 flex justify-between border-t border-border pt-1 text-ui-xs font-semibold"><span>Total</span><span className="font-mono">{usd(total)}</span></div>} />;
      }} />
  );

  return (
    <div className="space-y-2" data-testid={testId}>
      <div style={{ width: "100%", height }}>
        <ResponsiveContainer width="100%" height="100%">
          {useBars ? (
            <RBarChart data={data} margin={{ top: 8, right: 24, bottom: 0, left: 4 }} barCategoryGap="18%">
              <CartesianGrid {...GRID} strokeDasharray={undefined} />
              <XAxis dataKey="x" {...AXIS} tickFormatter={(v) => xFormat(String(v))} minTickGap={18} />
              <YAxis {...AXIS} width={54} tickFormatter={(v) => money(Number(v))} />
              {tooltip}
              {series.map((s) => (
                <Bar key={s.key} dataKey={s.key} name={s.label} stackId="cost" fill={s.color} stroke={surface} strokeWidth={1} isAnimationActive={false} />
              ))}
            </RBarChart>
          ) : (
            <ComposedChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: 4 }}>
              <CartesianGrid {...GRID} strokeDasharray={undefined} />
              <XAxis dataKey="x" {...AXIS} tickFormatter={(v) => xFormat(String(v))} minTickGap={24} />
              <YAxis {...AXIS} width={54} tickFormatter={(v) => money(Number(v))} />
              {tooltip}
              {series.map((s) => (
                <Area key={s.key} type="monotone" dataKey={s.key} name={s.label} stackId="cost" fill={s.color} fillOpacity={0.78}
                  stroke={surface} strokeWidth={1} isAnimationActive={false} />
              ))}
            </ComposedChart>
          )}
        </ResponsiveContainer>
      </div>
      {series.length > 1 && <Legend items={series.map((s) => ({ key: s.key, label: s.label, color: s.color }))} />}
      {legendExtra}
    </div>
  );
}

// ---------------------------------------------------------------- billed vs list (one axis, same unit)
export function BilledListChart({ data, height = 240, testId = "billed-list-chart" }: {
  data: { date: string; billed_cost: number | null; list_cost?: number | null }[];
  height?: number;
  testId?: string;
}) {
  const hasList = data.some((d) => isNum(d.list_cost));
  return (
    <div className="space-y-2" data-testid={testId}>
      <div style={{ width: "100%", height }}>
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: 4 }}>
            <defs>
              <linearGradient id="billed-fill" x1="0" x2="0" y1="0" y2="1">
                <stop offset="0%" stopColor={BASIS_COLOR.billed} stopOpacity={0.28} />
                <stop offset="100%" stopColor={BASIS_COLOR.billed} stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid {...GRID} strokeDasharray={undefined} />
            <XAxis dataKey="date" {...AXIS} tickFormatter={(v) => shortDate(String(v))} minTickGap={24} />
            <YAxis {...AXIS} width={54} tickFormatter={(v) => money(Number(v))} />
            <Tooltip {...TOOLTIP} labelFormatter={(v) => shortDate(String(v))} formatter={(v) => (isNum(v) ? usd(v) : "—")} />
            <Area type="monotone" dataKey="billed_cost" name="Billed" stroke={BASIS_COLOR.billed} strokeWidth={2} fill="url(#billed-fill)" dot={false} isAnimationActive={false} />
            {hasList && <Line type="monotone" dataKey="list_cost" name="List" stroke={BASIS_COLOR.list} strokeWidth={1.5} strokeDasharray="5 4" dot={false} isAnimationActive={false} />}
          </ComposedChart>
        </ResponsiveContainer>
      </div>
      {hasList && <Legend items={[{ key: "billed", label: "Billed (after discount)", color: BASIS_COLOR.billed }, { key: "list", label: "List (before discount)", color: BASIS_COLOR.list, dashed: true }]} />}
    </div>
  );
}

// ---------------------------------------------------------------- forecast (actual + forecast + p10–p90 band)
export interface ForecastPoint { date: string; actual_cost: number | null; forecast_cost: number | null; p10: number | null; p90: number | null }

export function ForecastChart({ series, today, height = 260, budgetLine, mode = "daily", thresholds = [], testId = "forecast-chart" }: {
  series: ForecastPoint[];
  today: string;
  height?: number;
  /** monthly budget amount (cumulative mode only) */
  budgetLine?: number | null;
  mode?: "daily" | "cumulative";
  thresholds?: number[];
  testId?: string;
}) {
  const data = useMemo(() => {
    if (mode === "daily") {
      return series.map((p) => ({
        date: p.date,
        actual: p.date <= today ? p.actual_cost : null,
        forecast: p.date >= today ? p.forecast_cost : null,
        band: p.date >= today && isNum(p.p10) && isNum(p.p90) ? [p.p10, p.p90] : null,
      }));
    }
    // cumulative month-to-date: actual through today, then actual MTD + forecast point estimate (no band — quantiles do not add)
    const month = today.slice(0, 7);
    let cum = 0;
    let lastActual = 0;
    return series.filter((p) => p.date.startsWith(month)).map((p) => {
      if (p.date <= today) {
        cum += isNum(p.actual_cost) ? p.actual_cost : 0;
        lastActual = cum;
        return { date: p.date, actual: cum, forecast: p.date === today ? cum : null, band: null };
      }
      lastActual += isNum(p.forecast_cost) ? p.forecast_cost : 0;
      return { date: p.date, actual: null, forecast: lastActual, band: null };
    });
  }, [series, today, mode]);

  const legend = [
    { key: "actual", label: mode === "daily" ? "Actual daily (billed)" : "Month-to-date (billed)", color: BASIS_COLOR.billed },
    { key: "forecast", label: mode === "daily" ? "Forecast (estimate)" : "Projected (estimate)", color: BASIS_COLOR.estimate, dashed: true },
    ...(mode === "daily" ? [{ key: "band", label: "p10–p90 range (estimate)", color: "hsl(var(--basis-estimate) / 0.25)" }] : []),
    ...(mode === "cumulative" && isNum(budgetLine) ? [{ key: "budget", label: "Budget", color: "hsl(var(--warning))", dashed: true }] : []),
  ];

  return (
    <div className="space-y-2" data-testid={testId} data-mode={mode}>
      <div style={{ width: "100%", height }}>
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={data} margin={{ top: 10, right: 16, bottom: 0, left: 4 }}>
            <CartesianGrid {...GRID} strokeDasharray={undefined} />
            <XAxis dataKey="date" {...AXIS} tickFormatter={(v) => shortDate(String(v))} minTickGap={24} />
            <YAxis {...AXIS} width={56} tickFormatter={(v) => money(Number(v))} domain={[0, "auto"]} />
            <Tooltip {...TOOLTIP} labelFormatter={(v) => shortDate(String(v))}
              formatter={(v, name) => {
                if (Array.isArray(v)) return [`${usd(v[0] as number)} – ${usd(v[1] as number)}`, String(name)];
                return [isNum(v) ? usd(v) : "—", String(name)];
              }} />
            {mode === "daily" && <Area type="monotone" dataKey="band" name="p10–p90 (estimate)" stroke="none" fill="hsl(var(--basis-estimate))" fillOpacity={0.16} isAnimationActive={false} connectNulls={false} />}
            <Line type="monotone" dataKey="actual" name={mode === "daily" ? "Actual (billed)" : "MTD (billed)"} stroke={BASIS_COLOR.billed} strokeWidth={2} dot={false} isAnimationActive={false} connectNulls />
            <Line type="monotone" dataKey="forecast" name={mode === "daily" ? "Forecast (estimate)" : "Projected (estimate)"} stroke={BASIS_COLOR.estimate} strokeWidth={2} strokeDasharray="5 4" dot={false} isAnimationActive={false} connectNulls />
            <ReferenceLine x={today} stroke="hsl(var(--muted-foreground))" strokeOpacity={0.6} label={{ value: "today", position: "insideTopLeft", fill: "hsl(var(--muted-foreground))", fontSize: 10 }} />
            {mode === "cumulative" && isNum(budgetLine) && (
              <ReferenceLine y={budgetLine} stroke="hsl(var(--warning))" strokeDasharray="6 4" ifOverflow="extendDomain"
                label={{ value: `Budget ${usd(budgetLine, { compact: true })}`, position: "insideTopRight", fill: "hsl(var(--warning))", fontSize: 10 }} />
            )}
            {mode === "cumulative" && isNum(budgetLine) && thresholds.filter((t) => t < 100).map((t) => (
              <ReferenceLine key={t} y={(budgetLine * t) / 100} stroke="hsl(var(--muted-foreground))" strokeOpacity={0.45}
                label={{ value: `${t}%`, position: "insideBottomLeft", fill: "hsl(var(--muted-foreground))", fontSize: 9 }} />
            ))}
          </ComposedChart>
        </ResponsiveContainer>
      </div>
      <Legend items={legend} />
    </div>
  );
}

// ---------------------------------------------------------------- anomaly mini chart
/** Daily cost around an anomaly: bars (the anomaly day in its severity colour), expected line, normal range band. */
export function AnomalyMiniChart({ points, day, expected, mad, color, height = 84 }: {
  points: { date: string; value: number | null }[];
  day: string;
  expected: number | null | undefined;
  mad: number | null | undefined;
  color: string;
  height?: number;
}) {
  // robust z = (x − median) / (1.4826 × MAD); |z| < 3.5 is the collector's lowest anomaly threshold
  const half = isNum(mad) ? 3.5 * 1.4826 * mad : null;
  return (
    <div style={{ width: "100%", height }} data-testid="anomaly-mini-chart">
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={points} margin={{ top: 6, right: 4, bottom: 0, left: 0 }}>
          <XAxis dataKey="date" hide />
          <YAxis hide domain={[0, "auto"]} />
          {isNum(expected) && half !== null && (
            <ReferenceArea y1={Math.max(0, expected - half)} y2={expected + half} fill="hsl(var(--muted-foreground))" fillOpacity={0.1} stroke="none" ifOverflow="extendDomain" />
          )}
          {isNum(expected) && <ReferenceLine y={expected} stroke="hsl(var(--muted-foreground))" strokeDasharray="4 3" ifOverflow="extendDomain" />}
          <Tooltip {...TOOLTIP} labelFormatter={(v) => shortDate(String(v))} formatter={(v) => [isNum(v) ? usd(v) : "—", "Billed"]} />
          <Bar dataKey="value" name="Billed" radius={[2, 2, 0, 0]} isAnimationActive={false}>
            {points.map((p) => <Cell key={p.date} fill={p.date === day ? color : "hsl(var(--muted-foreground) / 0.38)"} />)}
          </Bar>
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}
