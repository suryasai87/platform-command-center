// Helpers shared by the platform pages (Admin, How It Works, Coverage, Genie).
//
// `source: "live"` envelopes (read straight from a Databricks API at request time — the user picker, job status) are
// unwrapped by lib/api `get()` like any other tier (res.source === "live"); `unwrapLive` still accepts a raw envelope
// as `data` (older backends, tests), and `LivePill` adds a per-call explanation to the "Live" source.
import { Radio } from "lucide-react";
import { SourceMeta, SourcePill, Tooltip } from "../../components";
import { dateTime } from "../../lib/format";

export interface LiveMeta { live: boolean; as_of: string | null; degraded_reason: string | null }

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);

/** `{source: "live", data: X}` → X (plus whether it was live); anything else is returned as-is. */
export function unwrapLive<T>(body: unknown): { data: T | null; meta: LiveMeta } {
  if (isObj(body) && body.source === "live" && "data" in body) {
    return { data: body.data as T, meta: { live: true, as_of: (body.as_of as string) ?? null, degraded_reason: (body.degraded_reason as string) ?? null } };
  }
  return { data: (body ?? null) as T | null, meta: { live: false, as_of: null, degraded_reason: null } };
}

/** `data.items` of a list endpoint, tolerating a bare array, a live envelope or a missing body. */
export function itemsOf<T>(body: unknown): T[] {
  const { data } = unwrapLive<unknown>(body);
  if (Array.isArray(data)) return data as T[];
  if (isObj(data) && Array.isArray(data.items)) return data.items as T[];
  return [];
}

/** Blue "Live" pill: read straight from a Databricks API (or the deployment's settings) at request time. */
export function LivePill({ as_of, degraded_reason, what = "Read live from the Databricks API at request time — not a cached snapshot." }: {
  as_of?: string | null; degraded_reason?: string | null; what?: string;
}) {
  return (
    <Tooltip side="bottom" width={320} content={
      <span className="block space-y-1.5">
        <span className="block font-semibold">Live</span>
        <span className="block text-muted-foreground">{what}</span>
        {as_of && <span className="block font-mono">as of {dateTime(as_of)}</span>}
        {degraded_reason && <span className="block text-warning">Why degraded: {degraded_reason}</span>}
      </span>
    }>
      <span tabIndex={0} data-testid="source-pill" data-source="live"
        className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-info/35 bg-info/10 px-2.5 py-1 text-ui-xs font-semibold text-info">
        <Radio size={13} /> Live
        {degraded_reason && <span className="h-1.5 w-1.5 rounded-full bg-warning" aria-label="degraded" />}
      </span>
    </Tooltip>
  );
}

/** Source pill for any read: the shared pill for lakebase / warehouse / synthetic, the Live pill for live reads. */
export function AnySourcePill({ meta, live }: { meta?: SourceMeta | null; live?: LiveMeta | null }) {
  if (live?.live) return <LivePill as_of={live.as_of} degraded_reason={live.degraded_reason} />;
  if (meta?.source === "live") return <LivePill as_of={meta.as_of} degraded_reason={meta.degraded_reason} />;
  if (meta?.source) return <SourcePill {...meta} />;
  return null;
}
