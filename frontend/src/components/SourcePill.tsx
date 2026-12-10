import { Database, Layers, TriangleAlert, Radio } from "lucide-react";
import { ReactNode } from "react";
import { dateTime } from "../lib/format";
import type { Source } from "../lib/types";
import { Tooltip } from "./Tooltip";

/** What a page needs to say where its data came from — `useApi()` results satisfy it directly. */
export interface SourceMeta {
  source?: Source | null;
  as_of?: string | null;
  degraded_reason?: string | null;
}

const MAP: Record<Source, { label: string; cls: string; icon: ReactNode; explain: string }> = {
  lakebase: { label: "Lakebase", cls: "bg-success/10 border-success/35 text-success", icon: <Database size={13} />,
    explain: "Served from Lakebase (pcc_serving) — the collector's latest snapshot, in milliseconds." },
  warehouse: { label: "Warehouse", cls: "bg-info/10 border-info/35 text-info", icon: <Layers size={13} />,
    explain: "Served from the gold Delta tables in Unity Catalog through the SQL warehouse." },
  synthetic: { label: "Synthetic", cls: "bg-warning/10 border-warning/40 text-warning", icon: <TriangleAlert size={13} />,
    explain: "Lakebase and the warehouse were both unavailable, so this shows the shipped synthetic estate (Northwind Health — fictional). Not real telemetry." },
  live: { label: "Live API", cls: "bg-primary/10 border-primary/35 text-primary", icon: <Radio size={13} />,
    explain: "Read straight from a Databricks API at request time (e.g. the workspace directory or job status)." },
};

/** Which tier served the page: green Lakebase, blue warehouse, amber synthetic (+ the degraded reason on hover). */
export function SourcePill({ source, as_of, degraded_reason }: SourceMeta) {
  if (!source) return null;
  const m = MAP[source];
  return (
    <Tooltip side="bottom" width={340} content={
      <span className="block space-y-1.5">
        <span className="block font-semibold">{m.label}</span>
        <span className="block text-muted-foreground">{m.explain}</span>
        {as_of && <span className="block font-mono">as of {dateTime(as_of)}</span>}
        {degraded_reason && <span className="block text-warning" data-testid="degraded-reason">Why degraded: {degraded_reason}</span>}
      </span>
    }>
      <span tabIndex={0} data-testid="source-pill" data-source={source}
        className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-1 text-ui-xs font-semibold ${m.cls}`}>
        {m.icon}
        {m.label}
        {degraded_reason && source !== "synthetic" && <span className="h-1.5 w-1.5 rounded-full bg-warning" aria-label="degraded" />}
      </span>
    </Tooltip>
  );
}
