import { ChevronDown, ChevronRight, Copy } from "lucide-react";
import { useState } from "react";
import { parseJson } from "../lib/format";

function Node({ name, value, depth, open }: { name?: string; value: unknown; depth: number; open: number }) {
  const [expanded, setExpanded] = useState(depth < open);
  const isObj = value !== null && typeof value === "object";
  const key = name !== undefined ? <span className="text-info">{name}</span> : null;
  if (!isObj) {
    const cls = typeof value === "number" ? "text-violet" : typeof value === "boolean" ? "text-warning" : value === null ? "text-muted-foreground" : "text-success";
    return (
      <div className="pl-4" data-testid="json-leaf">
        {key}{key && <span className="text-muted-foreground">: </span>}
        <span className={cls}>{typeof value === "string" ? `"${value}"` : String(value)}</span>
      </div>
    );
  }
  const entries = Array.isArray(value) ? value.map((v, i) => [String(i), v] as const) : Object.entries(value as Record<string, unknown>);
  const brackets = Array.isArray(value) ? ["[", "]"] : ["{", "}"];
  return (
    <div className={depth ? "pl-4" : ""}>
      <button type="button" onClick={() => setExpanded((e) => !e)} className="inline-flex items-center gap-0.5 hover:text-foreground" aria-expanded={expanded}>
        {expanded ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
        {key}{key && <span className="text-muted-foreground">: </span>}
        <span className="text-muted-foreground">{brackets[0]}{!expanded && ` ${entries.length} ${Array.isArray(value) ? "items" : "keys"} ${brackets[1]}`}</span>
      </button>
      {expanded && (
        <>
          {entries.map(([k, v]) => <Node key={k} name={Array.isArray(value) ? undefined : k} value={v} depth={depth + 1} open={open} />)}
          <div className="pl-4 text-muted-foreground">{brackets[1]}</div>
        </>
      )}
    </div>
  );
}

/** Collapsible JSON (evidence, request params, plans). Accepts a value or JSON text; `open` = levels expanded. */
export function JsonView({ value, open = 1, maxHeight = 360, copy = true, testId = "json-view" }: {
  value: unknown;
  open?: number;
  maxHeight?: number;
  copy?: boolean;
  testId?: string;
}) {
  const data = typeof value === "string" ? parseJson<unknown>(value, value) : value;
  const [copied, setCopied] = useState(false);
  return (
    <div className="relative rounded-lg border border-border bg-muted/40 p-2.5 font-mono text-ui-2xs leading-relaxed" data-testid={testId}>
      {copy && (
        <button type="button" aria-label="Copy JSON" title="Copy JSON" className="absolute right-1.5 top-1.5 rounded p-1 text-muted-foreground hover:bg-accent hover:text-foreground"
          onClick={() => { void navigator.clipboard?.writeText(JSON.stringify(data, null, 2)); setCopied(true); setTimeout(() => setCopied(false), 1200); }}>
          {copied ? <span className="text-ui-2xs">copied</span> : <Copy size={12} />}
        </button>
      )}
      <div className="overflow-auto pr-6" style={{ maxHeight }}>
        {data !== null && typeof data === "object" ? <Node value={data} depth={0} open={open} /> : <span>{data === undefined ? "—" : String(data)}</span>}
      </div>
    </div>
  );
}
