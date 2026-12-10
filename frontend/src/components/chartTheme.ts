// Shared recharts styling so every chart reads as one system (tokens, mono numerics).
export const AXIS = {
  stroke: "hsl(var(--muted-foreground))",
  tick: { fill: "hsl(var(--muted-foreground))", fontSize: 11, fontFamily: "DM Mono, ui-monospace, monospace" },
  tickLine: false,
  axisLine: { stroke: "hsl(var(--border))" },
} as const;

export const GRID = { stroke: "hsl(var(--border))", strokeDasharray: "3 5", vertical: false } as const;

export const TOOLTIP = {
  contentStyle: {
    background: "hsl(var(--popover))",
    border: "1px solid hsl(var(--border))",
    borderRadius: 8,
    fontSize: 12,
    color: "hsl(var(--popover-foreground))",
    boxShadow: "0 12px 32px hsl(var(--shadow-color) / 0.35)",
  },
  labelStyle: { color: "hsl(var(--muted-foreground))", fontWeight: 600, marginBottom: 4 },
  itemStyle: { fontFamily: "DM Mono, ui-monospace, monospace", padding: 0 },
  cursor: { stroke: "hsl(var(--muted-foreground))", strokeOpacity: 0.35 },
} as const;

/** Categorical series colours (token-based, distinguishable in light + dark). */
export const SERIES = [
  "hsl(var(--primary))",
  "hsl(var(--info))",
  "hsl(var(--warning))",
  "hsl(var(--violet))",
  "hsl(var(--success))",
  "hsl(var(--db-orange))",
  "hsl(var(--destructive))",
];
