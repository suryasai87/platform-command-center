// Rendering a Genie answer: light markdown text, the generated SQL (collapsible + copy), the result table, a quick
// chart for two-column results, and links to the page of this app that owns what the answer is about.
import { ArrowRight, Check, ChevronRight, Copy } from "lucide-react";
import { Fragment, ReactNode, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { BarChart, Column, DataTable, TrendChart } from "../../components";
import { compact, shortDate } from "../../lib/format";

export interface GenieAnswer {
  conversation_id: string | null;
  message_id?: string | null;
  status?: string | null;
  text?: string | null;
  sql?: string | null;
  columns?: (string | { name: string; type?: string; type_name?: string })[] | null;
  rows?: (unknown[] | Record<string, unknown>)[] | null;
  suggested_questions?: string[] | null;
}

type Obj = Record<string, unknown>;

/** Column names + row objects, whatever shape the answer used (array rows or object rows). */
export function tableOf(a: GenieAnswer): { cols: string[]; rows: Obj[] } {
  const rawRows = Array.isArray(a.rows) ? a.rows : [];
  let cols = (Array.isArray(a.columns) ? a.columns : []).map((c) => (typeof c === "string" ? c : c?.name)).filter((c): c is string => !!c);
  if (!cols.length && rawRows.length && !Array.isArray(rawRows[0]) && rawRows[0] && typeof rawRows[0] === "object") cols = Object.keys(rawRows[0] as Obj);
  const rows = rawRows.map((r) => {
    if (Array.isArray(r)) return Object.fromEntries(cols.map((c, i) => [c, r[i]]));
    return (r && typeof r === "object" ? r : {}) as Obj;
  });
  return { cols, rows };
}

const toNum = (v: unknown): number | null => {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v.trim() !== "" && Number.isFinite(Number(v))) return Number(v);
  return null;
};
const looksDate = (v: unknown) => typeof v === "string" && /^\d{4}-\d{2}(-\d{2})?([T ][\d:.]+Z?)?$/.test(v);

/** A chart is drawn only when the result is exactly two columns: a label (or date) and a number. */
export function chartOf(cols: string[], rows: Obj[]): { kind: "trend" | "bar"; x: string; y: string; data: Obj[] } | null {
  if (cols.length !== 2 || rows.length < 2) return null;
  const [x, y] = cols;
  const nums = rows.map((r) => toNum(r[y]));
  if (nums.some((n) => n === null)) return null;
  const data = rows.map((r, i) => ({ [x]: String(r[x] ?? "—"), [y]: nums[i] }));
  if (rows.every((r) => looksDate(r[x]))) return { kind: "trend", x, y, data: [...data].sort((a, b) => String(a[x]).localeCompare(String(b[x]))) };
  return { kind: "bar", x, y, data: data.slice(0, 20) };
}

const PRINCIPAL_COLS = /^(principal(_key|_name)?|email|user(_name)?|grantee|identity|executed_by|actor|run_as|owner|requested_by)$/i;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** Pages of this app an answer is obviously about (≤ 4). Genie never acts; these are where you act. */
export function relatedLinks(a: GenieAnswer, question = ""): { to: string; label: string }[] {
  const { cols, rows } = tableOf(a);
  const out: { to: string; label: string }[] = [];
  const add = (to: string, label: string) => { if (!out.some((o) => o.to === to) && out.length < 4) out.push({ to, label }); };
  const lc = cols.map((c) => c.toLowerCase());
  for (const c of cols.filter((c) => PRINCIPAL_COLS.test(c))) {
    for (const r of rows.slice(0, 3)) {
      const v = String(r[c] ?? "").trim();
      if (/^(USER|GROUP|SP):/.test(v)) add(`/security/access?principal=${encodeURIComponent(v)}`, `${v.split(":").slice(1).join(":")} in Access Explorer`);
      else if (EMAIL.test(v)) add(`/security/access?principal=${encodeURIComponent(`USER:${v.toLowerCase()}`)}`, `${v} in Access Explorer`);
    }
  }
  const text = `${question} ${a.text ?? ""}`.toLowerCase();
  if (lc.some((c) => /finding|rule_id/.test(c)) || /\bfinding/.test(text)) add("/security/findings", "Risk Findings");
  if (lc.some((c) => /^alert/.test(c)) || /\balert/.test(text)) add("/security/alerts", "Alerts");
  if (lc.some((c) => /anomal|z_score/.test(c)) || /anomal/.test(text)) add("/cost/anomalies", "Cost anomalies");
  if (lc.some((c) => /rec_id|savings/.test(c)) || /saving|optimi[sz]/.test(text)) add("/cost/optimization", "Optimization");
  if (/budget|forecast/.test(text)) add("/cost/budgets", "Budgets & Forecast");
  if (lc.some((c) => /(billed|list)_cost|^cost|spend/.test(c)) || /\b(spend|cost|billed|dbu)/.test(text)) add("/cost/explorer", "Cost Explorer");
  if (lc.some((c) => /privilege|securable|grant/.test(c)) || /\b(admin|grant|privilege|access)\b/.test(text)) add("/security/access", "Access Explorer");
  return out;
}

/** **bold**, `code`, bullet / numbered lists and paragraphs — enough for Genie's prose without a markdown library. */
export function RichText({ text }: { text: string }) {
  const inline = (s: string, k: string): ReactNode[] => s.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).filter(Boolean).map((part, i) => (
    part.startsWith("**") ? <strong key={`${k}-${i}`}>{part.slice(2, -2)}</strong>
      : part.startsWith("`") ? <code key={`${k}-${i}`} className="rounded bg-muted px-1 font-mono text-[0.92em]">{part.slice(1, -1)}</code>
      : <Fragment key={`${k}-${i}`}>{part}</Fragment>
  ));
  const blocks = text.replace(/\r/g, "").split(/\n{2,}/);
  return (
    <div className="space-y-2 text-ui-sm leading-relaxed" data-testid="genie-text">
      {blocks.map((b, bi) => {
        const lines = b.split("\n").filter((l) => l.trim());
        if (lines.length && lines.every((l) => /^\s*([-*]|\d+\.)\s+/.test(l))) {
          const ordered = /^\s*\d+\./.test(lines[0]);
          const items = lines.map((l, li) => <li key={li}>{inline(l.replace(/^\s*([-*]|\d+\.)\s+/, ""), `${bi}-${li}`)}</li>);
          return ordered ? <ol key={bi} className="list-decimal space-y-0.5 pl-5">{items}</ol> : <ul key={bi} className="list-disc space-y-0.5 pl-5">{items}</ul>;
        }
        return <p key={bi}>{lines.map((l, li) => <Fragment key={li}>{li > 0 && <br />}{inline(l, `${bi}-${li}`)}</Fragment>)}</p>;
      })}
    </div>
  );
}

export function SqlBlock({ sql }: { sql: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <details className="group rounded-lg border border-border bg-muted/30" data-testid="genie-sql">
      <summary className="flex cursor-pointer list-none items-center gap-1.5 px-3 py-2 text-ui-xs font-semibold text-muted-foreground hover:text-foreground">
        <ChevronRight size={13} className="transition group-open:rotate-90" /> Generated SQL
        <span className="ml-auto font-normal">read-only query</span>
      </summary>
      <div className="relative border-t border-border">
        <button type="button" aria-label="Copy SQL" data-testid="genie-sql-copy"
          onClick={() => { void navigator.clipboard?.writeText(sql); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
          className="absolute right-2 top-2 inline-flex items-center gap-1 rounded-md border border-border bg-card px-2 py-1 text-ui-2xs font-semibold hover:bg-accent">
          {copied ? <><Check size={12} className="text-success" /> Copied</> : <><Copy size={12} /> Copy</>}
        </button>
        <pre className="max-h-72 overflow-auto px-3 py-2.5 pr-20 font-mono text-ui-2xs leading-relaxed"><code>{sql}</code></pre>
      </div>
    </details>
  );
}

export function ResultView({ answer, index }: { answer: GenieAnswer; index: number }) {
  const { cols, rows } = useMemo(() => tableOf(answer), [answer]);
  const chart = useMemo(() => chartOf(cols, rows), [cols, rows]);
  if (!cols.length) return null;
  const columns: Column<Obj>[] = cols.map((c) => {
    const numeric = rows.length > 0 && rows.every((r) => r[c] === null || r[c] === undefined || toNum(r[c]) !== null);
    return { key: c, header: c, sortable: true, align: numeric ? "right" : "left", mono: numeric,
      sortValue: (r: Obj) => (numeric ? toNum(r[c]) : String(r[c] ?? "")),
      render: (r: Obj) => {
        const v = r[c];
        if (v === null || v === undefined || v === "") return <span className="text-muted-foreground">—</span>;
        return typeof v === "object" ? JSON.stringify(v) : String(v);
      } };
  });
  return (
    <div className="space-y-3">
      {chart && (
        <div className="rounded-lg border border-border bg-card/40 p-2" data-testid="genie-chart" data-kind={chart.kind}>
          {chart.kind === "trend"
            ? <TrendChart data={chart.data} x={chart.x} series={[{ key: chart.y, label: chart.y }]} kind="area" height={220} yFormat={(v) => compact(v)} xFormat={shortDate} />
            : <BarChart data={chart.data} x={chart.x} series={[{ key: chart.y, label: chart.y }]} layout="vertical" height={Math.max(160, chart.data.length * 26)}
                yFormat={(v) => compact(v)} categoryWidth={150} xFormat={(v) => (v.length > 22 ? `${v.slice(0, 21)}…` : v)} />}
        </div>
      )}
      <DataTable columns={columns} rows={rows} rowKey={(_, i) => String(i)} pageSize={10} dense maxHeight={360}
        exportName={`genie-answer-${index + 1}`} testId="genie-result" caption={`${rows.length} row${rows.length === 1 ? "" : "s"}`} />
    </div>
  );
}

export function RelatedLinks({ links }: { links: { to: string; label: string }[] }) {
  if (!links.length) return null;
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-ui-xs" data-testid="genie-related">
      <span className="text-muted-foreground">Act on it in:</span>
      {links.map((l) => (
        <Link key={l.to} to={l.to} className="inline-flex items-center gap-1 rounded-full border border-primary/35 bg-primary/8 px-2.5 py-0.5 font-semibold text-primary hover:bg-primary/15">
          {l.label} <ArrowRight size={11} />
        </Link>
      ))}
    </div>
  );
}
