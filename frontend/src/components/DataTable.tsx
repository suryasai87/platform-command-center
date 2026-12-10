import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, Columns3, Download, Search, X } from "lucide-react";
import { ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { CsvCell, downloadText, toCsv } from "../lib/csv";
import { formatValue, FormatKind, NUMERIC_FORMATS } from "../lib/format";
import { EmptyState } from "./EmptyState";
import { Skeleton } from "./Skeleton";

export interface Column<T> {
  key: string;
  header: ReactNode;
  /** Plain-text name for the column chooser + CSV header (defaults to `header` when it is a string, else `key`). */
  label?: string;
  /** Custom cell. Defaults to formatValue(row[key], format). */
  render?: (row: T) => ReactNode;
  format?: FormatKind;
  align?: "left" | "right" | "center";
  /** Monospace (ids, numbers). Numeric formats are mono by default. */
  mono?: boolean;
  sortable?: boolean;
  /** Value used for sorting (defaults to row[key]). */
  sortValue?: (row: T) => string | number | boolean | null | undefined;
  /** Text the filter box matches (defaults to the formatted value). */
  filterValue?: (row: T) => string;
  /** Value written to the CSV (defaults to the raw value; objects as JSON). */
  csvValue?: (row: T) => CsvCell;
  width?: number | string;
  /** Header tooltip. */
  title?: string;
  /** Hidden until the user shows it in the column chooser. */
  hidden?: boolean;
  /** Cannot be hidden. */
  required?: boolean;
}

export interface ExportInfo<T> { rows: T[]; csv: string; filename: string }

export interface DataTableProps<T> {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T, index: number) => string;
  onRowClick?: (row: T) => void;
  initialSort?: { key: string; dir: "asc" | "desc" };
  maxHeight?: number | string;
  empty?: ReactNode;
  dense?: boolean;
  selectedKey?: string | null;
  caption?: string;
  testId?: string;
  /** Text filter box (default on). */
  filterable?: boolean;
  filterPlaceholder?: string;
  /** Column chooser (default on). */
  columnChooser?: boolean;
  /** CSV file name stem (default "export"); `false` hides the export button. */
  exportName?: string | false;
  /** Called after a CSV export (log it — every export is evidence: POST to the owning API → pcc.export_log). */
  onExport?: (info: ExportInfo<T>) => void;
  /** Rows per page (default 25; 0 = no pagination). */
  pageSize?: number;
  /** Extra controls rendered in the toolbar (left of the buttons). */
  toolbar?: ReactNode;
  loading?: boolean;
}

const ALIGN = { left: "text-left", right: "text-right", center: "text-center" } as const;
const PAGE_SIZES = [10, 25, 50, 100];

function labelOf<T>(c: Column<T>): string {
  return c.label ?? (typeof c.header === "string" ? c.header : c.key);
}

function raw<T>(row: T, key: string): unknown {
  return (row as Record<string, unknown>)[key];
}

function cellText<T>(c: Column<T>, row: T): string {
  if (c.filterValue) return c.filterValue(row);
  const v = raw(row, c.key);
  return v === null || v === undefined ? "" : formatValue(v, c.format ?? "text");
}

function csvOf<T>(c: Column<T>, row: T): CsvCell {
  if (c.csvValue) return c.csvValue(row);
  const v = raw(row, c.key);
  if (v === null || v === undefined) return "";
  return typeof v === "object" ? JSON.stringify(v) : (v as CsvCell);
}

/**
 * Data table: sortable columns (nulls last), text filter, column chooser, CSV export of the FILTERED rows (all
 * pages, visible columns, current sort), pagination, sticky header, row click / keyboard Enter, empty state.
 */
export function DataTable<T extends object>(p: DataTableProps<T>) {
  const { columns, rows, rowKey, onRowClick, maxHeight = 520, dense = false, selectedKey, caption, testId = "data-table" } = p;
  const filterable = p.filterable !== false;
  const chooser = p.columnChooser !== false;
  const exportName = p.exportName === undefined ? "export" : p.exportName;
  const [sort, setSort] = useState<{ key: string; dir: "asc" | "desc" } | null>(p.initialSort ?? null);
  const [query, setQuery] = useState("");
  const [hidden, setHidden] = useState<Set<string>>(() => new Set(columns.filter((c) => c.hidden).map((c) => c.key)));
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(p.pageSize ?? 25);
  const [chooserOpen, setChooserOpen] = useState(false);
  const chooserRef = useRef<HTMLDivElement | null>(null);

  const visible = useMemo(() => columns.filter((c) => !hidden.has(c.key)), [columns, hidden]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter((r) => visible.some((c) => cellText(c, r).toLowerCase().includes(q)));
  }, [rows, query, visible]);

  const sorted = useMemo(() => {
    if (!sort) return filtered;
    const col = columns.find((c) => c.key === sort.key);
    if (!col) return filtered;
    const get = col.sortValue ?? ((r: T) => raw(r, col.key) as string | number | boolean | null | undefined);
    const out = [...filtered];
    out.sort((a, b) => {
      const va = get(a), vb = get(b);
      const na = va === null || va === undefined || va === "", nb = vb === null || vb === undefined || vb === "";
      if (na && nb) return 0;
      if (na) return 1; // nulls last in both directions
      if (nb) return -1;
      const cmp = typeof va === "number" && typeof vb === "number" ? va - vb : String(va).localeCompare(String(vb), undefined, { numeric: true });
      return sort.dir === "asc" ? cmp : -cmp;
    });
    return out;
  }, [filtered, sort, columns]);

  useEffect(() => { setPage(0); }, [query, sort, rows.length, pageSize]);
  useEffect(() => {
    if (!chooserOpen) return;
    const close = (e: MouseEvent) => { if (chooserRef.current && !chooserRef.current.contains(e.target as Node)) setChooserOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setChooserOpen(false); };
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", esc); };
  }, [chooserOpen]);

  const pages = pageSize > 0 ? Math.max(1, Math.ceil(sorted.length / pageSize)) : 1;
  const current = Math.min(page, pages - 1);
  const shown = pageSize > 0 ? sorted.slice(current * pageSize, (current + 1) * pageSize) : sorted;

  const toggleSort = (key: string) =>
    setSort((s) => (!s || s.key !== key ? { key, dir: "desc" } : s.dir === "desc" ? { key, dir: "asc" } : null));

  const exportCsv = () => {
    const csv = toCsv(visible.map(labelOf), sorted.map((r) => visible.map((c) => csvOf(c, r))));
    const stamp = new Date().toISOString().slice(0, 10);
    const filename = `${exportName || "export"}-${stamp}.csv`;
    downloadText(filename, csv);
    p.onExport?.({ rows: sorted, csv, filename });
  };

  const pad = dense ? "px-2.5 py-1.5" : "px-3 py-2";
  const toolbarNeeded = filterable || chooser || exportName !== false || p.toolbar;

  return (
    <div className="min-w-0 space-y-2" data-testid={testId}>
      {toolbarNeeded && (
        <div className="flex flex-wrap items-center gap-2">
          {filterable && (
            <label className="relative flex min-w-[12rem] flex-1 items-center sm:max-w-xs">
              <Search size={13} className="pointer-events-none absolute left-2.5 text-muted-foreground" />
              <input type="search" name="table-filter" value={query} onChange={(e) => setQuery(e.target.value)}
                placeholder={p.filterPlaceholder ?? "Filter rows…"} aria-label="Filter rows" data-testid="table-filter"
                className="h-8 w-full rounded-lg border border-border bg-card/60 pl-8 pr-7 text-ui-sm outline-none placeholder:text-muted-foreground focus:border-ring" />
              {query && (
                <button type="button" onClick={() => setQuery("")} aria-label="Clear filter" className="absolute right-1.5 rounded p-0.5 text-muted-foreground hover:text-foreground">
                  <X size={13} />
                </button>
              )}
            </label>
          )}
          {p.toolbar}
          <div className="ml-auto flex items-center gap-2">
            <span className="text-ui-2xs text-muted-foreground" data-testid="table-count">
              {sorted.length === rows.length ? `${rows.length.toLocaleString()} rows` : `${sorted.length.toLocaleString()} of ${rows.length.toLocaleString()} rows`}
            </span>
            {chooser && (
              <div className="relative" ref={chooserRef}>
                <button type="button" onClick={() => setChooserOpen((o) => !o)} aria-expanded={chooserOpen} aria-haspopup="true" data-testid="table-columns"
                  className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-border bg-card/60 px-2.5 text-ui-xs font-semibold hover:bg-accent">
                  <Columns3 size={13} /> Columns
                </button>
                {chooserOpen && (
                  <div role="menu" className="absolute right-0 z-20 mt-1 max-h-72 w-56 overflow-auto rounded-lg border border-border bg-popover p-1.5 shadow-2xl" data-testid="table-columns-menu">
                    {columns.map((c) => (
                      <label key={c.key} className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-ui-xs hover:bg-accent">
                        <input type="checkbox" checked={!hidden.has(c.key)} disabled={c.required || (!hidden.has(c.key) && visible.length === 1)}
                          onChange={() => setHidden((h) => { const n = new Set(h); if (n.has(c.key)) n.delete(c.key); else n.add(c.key); return n; })} />
                        {labelOf(c)}
                      </label>
                    ))}
                  </div>
                )}
              </div>
            )}
            {exportName !== false && (
              <button type="button" onClick={exportCsv} disabled={!sorted.length} data-testid="table-export"
                title="Download the filtered rows (all pages, visible columns) as CSV"
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-border bg-card/60 px-2.5 text-ui-xs font-semibold hover:bg-accent disabled:opacity-45">
                <Download size={13} /> CSV
              </button>
            )}
          </div>
        </div>
      )}

      {p.loading && !rows.length ? (
        <div className="space-y-2 rounded-lg border border-border/80 p-3" role="status" aria-label="Loading rows…">
          {Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="h-5 w-full" />)}
        </div>
      ) : !rows.length ? (
        <>{p.empty ?? <EmptyState compact title="No rows" message="Nothing to show for the current scope." />}</>
      ) : !sorted.length ? (
        <EmptyState compact title="No matching rows" message={<>Nothing matches “{query}”. Clear the filter to see all {rows.length} rows.</>} />
      ) : (
        <div className="overflow-auto rounded-lg border border-border/80" style={{ maxHeight }}>
          <table className="w-full border-collapse text-ui-sm">
            {caption && <caption className="sr-only">{caption}</caption>}
            <thead className="sticky top-0 z-[1] bg-card/95 backdrop-blur">
              <tr>
                {visible.map((c) => {
                  const sortable = c.sortable !== false;
                  const active = sort?.key === c.key;
                  const align = c.align ?? (c.format && NUMERIC_FORMATS.includes(c.format) ? "right" : "left");
                  return (
                    <th key={c.key} scope="col" title={c.title} style={{ width: c.width }}
                      aria-sort={active ? (sort!.dir === "asc" ? "ascending" : "descending") : undefined}
                      className={`${pad} whitespace-nowrap border-b border-border text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground ${ALIGN[align]}`}>
                      {sortable ? (
                        <button type="button" onClick={() => toggleSort(c.key)} className={`inline-flex items-center gap-1 hover:text-foreground ${align === "right" ? "flex-row-reverse" : ""}`}>
                          {c.header}
                          {active ? (sort!.dir === "asc" ? <ArrowUp size={11} /> : <ArrowDown size={11} />) : <ArrowUpDown size={11} className="opacity-40" />}
                        </button>
                      ) : c.header}
                    </th>
                  );
                })}
              </tr>
            </thead>
            <tbody>
              {shown.map((r, i) => {
                const k = rowKey(r, current * pageSize + i);
                const sel = selectedKey != null && selectedKey === k;
                return (
                  <tr key={k} data-testid="data-row"
                    onClick={onRowClick ? () => onRowClick(r) : undefined}
                    onKeyDown={onRowClick ? (e) => { if (e.key === "Enter") onRowClick(r); } : undefined}
                    tabIndex={onRowClick ? 0 : undefined}
                    aria-selected={onRowClick ? sel : undefined}
                    className={`border-b border-border/50 last:border-0 ${onRowClick ? "cursor-pointer hover:bg-accent/60 focus-visible:bg-accent/60" : ""} ${sel ? "bg-primary/10" : ""}`}>
                    {visible.map((c) => {
                      const numeric = !!c.format && NUMERIC_FORMATS.includes(c.format);
                      const align = c.align ?? (numeric ? "right" : "left");
                      const mono = c.mono ?? numeric;
                      return (
                        <td key={c.key} className={`${pad} ${ALIGN[align]} ${mono ? "font-mono tabular-nums" : ""} align-middle`}>
                          {c.render ? c.render(r) : formatValue(raw(r, c.key), c.format ?? "text")}
                        </td>
                      );
                    })}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {pageSize > 0 && sorted.length > Math.min(...PAGE_SIZES) && (
        <div className="flex flex-wrap items-center justify-end gap-2 text-ui-2xs text-muted-foreground" data-testid="table-pager">
          <label className="flex items-center gap-1">
            Rows per page
            <select name="page-size" value={pageSize} onChange={(e) => setPageSize(Number(e.target.value))} aria-label="Rows per page"
              className="h-7 rounded border border-border bg-card/60 px-1 text-ui-2xs">
              {PAGE_SIZES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </label>
          <span data-testid="table-range">
            {(current * pageSize + 1).toLocaleString()}–{Math.min((current + 1) * pageSize, sorted.length).toLocaleString()} of {sorted.length.toLocaleString()}
          </span>
          <button type="button" onClick={() => setPage(current - 1)} disabled={current === 0} aria-label="Previous page" data-testid="table-page-prev"
            className="rounded border border-border p-1 hover:bg-accent disabled:opacity-40"><ChevronLeft size={13} /></button>
          <button type="button" onClick={() => setPage(current + 1)} disabled={current >= pages - 1} aria-label="Next page" data-testid="table-page-next"
            className="rounded border border-border p-1 hover:bg-accent disabled:opacity-40"><ChevronRight size={13} /></button>
        </div>
      )}
    </div>
  );
}
