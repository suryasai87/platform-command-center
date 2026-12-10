import { Loader2, Search } from "lucide-react";
import { KeyboardEvent, useEffect, useId, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useDebounced } from "../hooks/useDebounced";
import { ApiError, get } from "../lib/api";
import type { SearchResponse, SearchResult } from "../lib/types";

type State = { kind: "idle" } | { kind: "loading" } | { kind: "results"; results: SearchResult[] } | { kind: "unavailable" } | { kind: "error"; message: string };

/**
 * Global search (principals, groups, securables, findings, alerts …) → GET /api/search?q= (backend-security).
 * A 404 (endpoint not built yet) shows "Search is not available yet" — never an error. "/" focuses the box.
 */
export function GlobalSearch() {
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const [state, setState] = useState<State>({ kind: "idle" });
  const [active, setActive] = useState(0);
  const debounced = useDebounced(q.trim(), 250);
  const navigate = useNavigate();
  const input = useRef<HTMLInputElement | null>(null);
  const box = useRef<HTMLDivElement | null>(null);
  const listId = useId();

  useEffect(() => {
    if (debounced.length < 2) { setState({ kind: "idle" }); return; }
    let live = true;
    setState({ kind: "loading" });
    get<SearchResponse | SearchResult[]>(`/search?q=${encodeURIComponent(debounced)}`)
      .then((env) => {
        if (!live) return;
        const d = env.data as SearchResponse | SearchResult[] | null;
        const results = Array.isArray(d) ? d : Array.isArray(d?.results) ? d!.results : [];
        setState({ kind: "results", results });
        setActive(0);
      })
      .catch((e: unknown) => {
        if (!live) return;
        if (e instanceof ApiError && (e.status === 404 || e.status === 405)) setState({ kind: "unavailable" });
        else setState({ kind: "error", message: e instanceof Error ? e.message : String(e) });
      });
    return () => { live = false; };
  }, [debounced]);

  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      const typing = t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable);
      if (e.key === "/" && !typing) { e.preventDefault(); input.current?.focus(); }
    };
    const onClick = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onClick);
    return () => { document.removeEventListener("keydown", onKey); document.removeEventListener("mousedown", onClick); };
  }, []);

  const results = state.kind === "results" ? state.results : [];
  const go = (r: SearchResult) => { setOpen(false); setQ(""); navigate(r.route); };
  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Escape") { setOpen(false); input.current?.blur(); }
    if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => Math.min(a + 1, Math.max(results.length - 1, 0))); }
    if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)); }
    if (e.key === "Enter" && results[active]) { e.preventDefault(); go(results[active]); }
  };

  return (
    <div ref={box} className="relative w-full max-w-md" data-testid="global-search">
      <label className="relative flex items-center">
        <Search size={14} className="pointer-events-none absolute left-2.5 text-muted-foreground" />
        <input ref={input} type="search" name="global-search" value={q} placeholder="Search principals, objects, findings…  /"
          onChange={(e) => { setQ(e.target.value); setOpen(true); }} onFocus={() => setOpen(true)} onKeyDown={onKeyDown}
          role="combobox" aria-expanded={open && q.trim().length >= 2} aria-controls={listId} aria-label="Global search"
          className="h-8 w-full rounded-lg border border-border bg-card/70 pl-8 pr-8 text-ui-sm outline-none placeholder:text-muted-foreground focus:border-ring" />
        {state.kind === "loading" && <Loader2 size={14} className="absolute right-2.5 animate-spin text-muted-foreground" />}
      </label>
      {open && q.trim().length >= 2 && (
        <div id={listId} role="listbox" className="absolute left-0 right-0 z-[60] mt-1 max-h-96 overflow-auto rounded-lg border border-border bg-popover p-1 shadow-2xl" data-testid="search-results">
          {state.kind === "unavailable" && <div className="px-3 py-2 text-ui-xs text-muted-foreground" data-testid="search-unavailable">Search is not available yet.</div>}
          {state.kind === "error" && <div className="px-3 py-2 text-ui-xs text-destructive">Search failed: {state.message}</div>}
          {state.kind === "loading" && <div className="px-3 py-2 text-ui-xs text-muted-foreground">Searching…</div>}
          {state.kind === "results" && !results.length && <div className="px-3 py-2 text-ui-xs text-muted-foreground">No matches for “{debounced}”.</div>}
          {results.map((r, i) => (
            <button key={`${r.kind}:${r.id}`} type="button" role="option" aria-selected={i === active} onMouseEnter={() => setActive(i)} onClick={() => go(r)}
              data-testid="search-result"
              className={`flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left ${i === active ? "bg-accent" : ""}`}>
              <span className="w-20 shrink-0 truncate text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">{r.kind}</span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-ui-sm font-medium">{r.label}</span>
                {r.sublabel && <span className="block truncate text-ui-2xs text-muted-foreground">{r.sublabel}</span>}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
