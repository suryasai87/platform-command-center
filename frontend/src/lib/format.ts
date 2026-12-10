// Formatting helpers — every number on screen goes through one of these.
import type { Basis } from "./types";

const DASH = "—";
const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

export function num(v: number | null | undefined, digits = 0): string {
  if (!isNum(v)) return DASH;
  return v.toLocaleString("en-US", { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

/** 12345 → "12.3k", 2_500_000 → "2.5M", 3.2e9 → "3.2B". */
export function compact(v: number | null | undefined): string {
  if (!isNum(v)) return DASH;
  const a = Math.abs(v);
  if (a >= 1e9) return `${(v / 1e9).toFixed(1)}B`;
  if (a >= 1e6) return `${(v / 1e6).toFixed(1)}M`;
  if (a >= 1e4) return `${(v / 1e3).toFixed(1)}k`;
  return num(v, a < 10 && v % 1 !== 0 ? 1 : 0);
}

/** Ratio 0–1 → "52.3%". */
export function pct(v: number | null | undefined, digits = 1): string {
  return isNum(v) ? `${(v * 100).toFixed(digits)}%` : DASH;
}

/** Already-a-percent value (deviation_pct = 340.5) → "340.5%". */
export function pctRaw(v: number | null | undefined, digits = 1): string {
  return isNum(v) ? `${v.toFixed(digits)}%` : DASH;
}

/** Signed percent change of an already-percent value: 12.5 → "+12.5%". */
export function pctDelta(v: number | null | undefined, digits = 1): string {
  if (!isNum(v)) return DASH;
  return `${v > 0 ? "+" : v < 0 ? "−" : "±"}${Math.abs(v).toFixed(digits)}%`;
}

/** USD: 1234.5 → "$1,235"; < $100 keeps cents; `compact` → "$1.2k". */
export function usd(v: number | null | undefined, opts: { compact?: boolean; digits?: number } = {}): string {
  if (!isNum(v)) return DASH;
  const sign = v < 0 ? "−" : "";
  const a = Math.abs(v);
  if (opts.compact && a >= 1e4) return `${sign}$${compact(a)}`;
  const digits = opts.digits ?? (a < 100 ? 2 : 0);
  return `${sign}$${a.toLocaleString("en-US", { minimumFractionDigits: digits, maximumFractionDigits: digits })}`;
}

export const BASIS_LABEL: Record<Basis, string> = {
  billed: "billed",
  list: "list",
  estimate: "estimate",
  allocated: "allocated",
};

/** What each cost basis means (BasisBadge tooltip). */
export const BASIS_EXPLAIN: Record<Basis, string> = {
  billed: "Billed — system.billing.cost effective cost, after negotiated discounts. The authoritative number.",
  list: "List — system.billing.cost list cost, before discounts (per-query attributed cost is list-priced).",
  estimate: "Estimate — computed by this app (forecast, savings, labour, idle cost); always shown with its method.",
  allocated: "Allocated — shared cost spread by a chargeback rule; always shown with the rule.",
};

/** "$1,235 billed" — a money value with its basis spelled out (for text where a BasisBadge does not fit). */
export function usdWithBasis(v: number | null | undefined, basis: Basis, opts: { compact?: boolean } = {}): string {
  const s = usd(v, opts);
  return s === DASH ? DASH : `${s} ${BASIS_LABEL[basis]}`;
}

/** Bytes → "3.1 GB". */
export function bytes(v: number | null | undefined): string {
  if (!isNum(v)) return DASH;
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let x = Math.abs(v);
  let i = 0;
  while (x >= 1024 && i < units.length - 1) { x /= 1024; i += 1; }
  return `${(v < 0 ? -x : x).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

/** Minutes → human duration: 45 → "45 min", 135 → "2 h 15 min", 3000 → "2.1 d". */
export function duration(min: number | null | undefined): string {
  if (!isNum(min)) return DASH;
  if (min < 1) return `${Math.round(min * 60)} s`;
  if (min < 60) return `${Math.round(min)} min`;
  if (min < 48 * 60) {
    const h = Math.floor(min / 60);
    const m = Math.round(min - h * 60);
    return m ? `${h} h ${m} min` : `${h} h`;
  }
  return `${(min / 1440).toFixed(1)} d`;
}

function toDate(v: string | Date | null | undefined): Date | null {
  if (!v) return null;
  const d = v instanceof Date ? v : new Date(/^\d{4}-\d{2}-\d{2}$/.test(v) ? `${v}T00:00:00Z` : v);
  return Number.isNaN(d.getTime()) ? null : d;
}

/** "2026-12-07" → "7 Dec 2026" (UTC). */
export function date(v: string | Date | null | undefined): string {
  const d = toDate(v);
  return d ? d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : DASH;
}

/** "2026-12-07" → "7 Dec" (UTC) — chart axes. */
export function shortDate(v: string | Date | null | undefined): string {
  const d = toDate(v);
  return d ? d.toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" }) : DASH;
}

/** ISO timestamp → "7 Dec 2026, 14:05 UTC". */
export function dateTime(v: string | Date | null | undefined): string {
  const d = toDate(v);
  if (!d) return DASH;
  const day = d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  const t = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: "UTC" });
  return `${day}, ${t} UTC`;
}

/** Relative age vs now: "just now", "3 min ago", "2 h ago", "4 d ago"; future → "in 3 h". */
export function ago(v: string | Date | null | undefined, now: Date = new Date()): string {
  const d = toDate(v);
  if (!d) return DASH;
  const s = Math.round((now.getTime() - d.getTime()) / 1000);
  const a = Math.abs(s);
  const txt = a < 60 ? null : a < 3600 ? `${Math.round(a / 60)} min` : a < 86400 ? `${Math.round(a / 3600)} h` : `${Math.round(a / 86400)} d`;
  if (!txt) return "just now";
  return s >= 0 ? `${txt} ago` : `in ${txt}`;
}

/** SNAKE_CASE / snake_case → "Snake case". */
export function humanize(v: string | null | undefined): string {
  if (!v) return DASH;
  const s = v.replace(/[_-]+/g, " ").trim().toLowerCase();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Pick a formatter by name — used by KpiTile / DataTable column specs. */
export type FormatKind =
  | "num" | "num1" | "compact" | "pct" | "pct_raw" | "usd" | "usd_compact" | "bytes" | "duration"
  | "date" | "datetime" | "ago" | "bool" | "text";

export const NUMERIC_FORMATS: FormatKind[] = ["num", "num1", "compact", "pct", "pct_raw", "usd", "usd_compact", "bytes", "duration"];

export function formatValue(v: unknown, kind: FormatKind = "text"): string {
  switch (kind) {
    case "num": return num(v as number);
    case "num1": return num(v as number, 1);
    case "compact": return compact(v as number);
    case "pct": return pct(v as number);
    case "pct_raw": return pctRaw(v as number);
    case "usd": return usd(v as number);
    case "usd_compact": return usd(v as number, { compact: true });
    case "bytes": return bytes(v as number);
    case "duration": return duration(v as number);
    case "date": return date(v as string);
    case "datetime": return dateTime(v as string);
    case "ago": return ago(v as string);
    case "bool": return v === true ? "yes" : v === false ? "no" : "unknown";
    default: return v === null || v === undefined || v === "" ? DASH : typeof v === "object" ? JSON.stringify(v) : String(v);
  }
}

/** Parse a JSON-text column (evidence, permission_path, …); returns `fallback` on bad input. */
export function parseJson<T = unknown>(v: unknown, fallback: T): T {
  if (v === null || v === undefined || v === "") return fallback;
  if (typeof v !== "string") return v as T;
  try {
    return JSON.parse(v) as T;
  } catch {
    return fallback;
  }
}
