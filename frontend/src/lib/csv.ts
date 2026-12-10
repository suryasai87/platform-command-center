// CSV export used by DataTable (the filtered rows, visible columns). RFC 4180 quoting; formula-injection safe.

export type CsvCell = string | number | boolean | null | undefined;

/** Quote a cell; prefix cells starting with = + - @ (spreadsheet formula injection) with an apostrophe. */
export function csvCell(v: CsvCell): string {
  if (v === null || v === undefined) return "";
  let s = typeof v === "string" ? v : String(v);
  if (typeof v === "string" && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function toCsv(header: string[], rows: CsvCell[][]): string {
  return [header.map(csvCell).join(","), ...rows.map((r) => r.map(csvCell).join(","))].join("\r\n") + "\r\n";
}

/** Trigger a browser download of `text` (no-op where URL.createObjectURL is unavailable, e.g. tests). */
export function downloadText(filename: string, text: string, mime = "text/csv;charset=utf-8"): void {
  if (typeof URL === "undefined" || typeof URL.createObjectURL !== "function") return;
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
