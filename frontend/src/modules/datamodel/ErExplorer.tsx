// The zoomable data-model explorer: Architecture → Domains → Entities → Columns.
//
//   <ErExplorer model={toErModel(payload)} sourceSlot={<SourceChip …/>} filePrefix="mapa-data-model" />
//
// The segmented control switches level; clicking zooms in (architecture layer → its domains, domain → its
// entities, entity → its columns; a table at the Columns level opens its drawer); the breadcrumb and "Zoom out" go
// back up. Wheel / pinch zoom, pan and "Fit to screen" come from the canvas. Export SVG / Download PNG render the
// current level client-side. The xyflow canvas is a lazy chunk; the exporter is loaded on first use.
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { AlertTriangle, ChevronRight, FileCode2, FileImage, Info, Maximize2, ZoomOut } from "lucide-react";
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { ActivateTarget } from "./ErCanvas";
import { ArchDrawer, TableDrawer } from "./Drawers";
import { focusOf, layoutEr } from "./layout";
import { Legend } from "./Legend";
import { LEVELS, LEVEL_META, type ErFocus, type ErLevel, type ErModel } from "./types";
import { Btn, ErBoundary, Segmented, cx } from "./ui";

const ErCanvas = lazy(() => import("./ErCanvas"));

export interface ErExplorerProps {
  model: ErModel;
  /** Rendered at the right of the toolbar (e.g. the host's data-source pill). */
  sourceSlot?: ReactNode;
  /** Export file names: `<filePrefix>-<level>.svg|png`. */
  filePrefix?: string;
  initialLevel?: ErLevel;
  height?: number | string;
  /** Dark palette; defaults to the `dark` class on <html>. */
  dark?: boolean;
  legend?: boolean;
  className?: string;
}

type DrawerTarget = { kind: "table" | "arch"; id: string } | null;

function scopeFocus(level: ErLevel, f: ErFocus): ErFocus {
  if (level === "architecture") return f.lane ? { lane: f.lane } : {};
  if (level === "domain") return f.domain ? { domain: f.domain } : f.lane ? { lane: f.lane } : {};
  if (level === "entity") return f.domain ? { domain: f.domain, ...(f.table ? { table: f.table } : {}) } : f.lane ? { lane: f.lane } : {};
  return f.table ? { domain: f.domain, table: f.table } : f.domain ? { domain: f.domain } : {};
}

export function ErExplorer({ model, sourceSlot, filePrefix = "data-model", initialLevel = "architecture", height = "min(70vh, 760px)", dark: darkProp, legend = true, className }: ErExplorerProps) {
  const still = !!useReducedMotion();
  const dark = darkProp ?? (typeof document !== "undefined" && document.documentElement.classList.contains("dark"));
  const [level, setLevel] = useState<ErLevel>(initialLevel);
  const [focus, setFocus] = useState<ErFocus>({});
  const dir = useRef(1);
  const [fitTick, setFitTick] = useState(0);
  const [drawer, setDrawer] = useState<DrawerTarget>(null);
  const [busy, setBusy] = useState<"svg" | "png" | null>(null);
  const [exportMsg, setExportMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const layout = useMemo(() => layoutEr(model, level), [model, level]);
  const { keys, rect } = useMemo(() => focusOf(layout, focus), [layout, focus]);
  const domain = focus.domain ? model.domains.find((d) => d.id === focus.domain) : undefined;
  const table = focus.table ? model.tables.find((t) => t.id === focus.table) : undefined;
  const lane = focus.lane ? model.lanes.find((l) => l.id === focus.lane) : undefined;

  const go = useCallback((next: ErLevel, f: ErFocus) => {
    setLevel((cur) => { dir.current = LEVELS.indexOf(next) >= LEVELS.indexOf(cur) ? 1 : -1; return next; });
    setFocus(scopeFocus(next, f));
  }, []);

  const onActivate = useCallback((t: ActivateTarget) => {
    if (t.kind === "arch") {
      const n = model.architecture.nodes.find((x) => x.id === t.id);
      if (n?.lane && level === "architecture") go("domain", { lane: n.lane });
      else setDrawer({ kind: "arch", id: t.id });
    } else if (t.kind === "domain") {
      if (level === "domain") go("entity", { domain: t.id });
      else setFocus((f) => (f.domain === t.id && !f.table ? {} : { domain: t.id }));
    } else if (t.kind === "entity") {
      const tb = model.tables.find((x) => x.id === t.id);
      go("column", { domain: tb?.domain, table: t.id });
    } else {
      const tb = model.tables.find((x) => x.id === t.id);
      setFocus({ domain: tb?.domain, table: t.id });
      setDrawer({ kind: "table", id: t.id });
    }
  }, [model, level, go]);

  const zoomOut = useCallback(() => {
    if (level === "column") go("entity", { domain: focus.domain ?? table?.domain });
    else if (level === "entity") go("domain", focus.domain ? { domain: focus.domain } : { lane: focus.lane });
    else if (level === "domain") {
      const d = focus.domain ? model.tables.find((t) => t.domain === focus.domain) : undefined;
      go("architecture", { lane: focus.lane ?? d?.lane });
    }
  }, [level, focus, table, model, go]);

  const crumbs: { key: string; label: string; onClick: () => void }[] = [{ key: "arch", label: "Architecture", onClick: () => go("architecture", {}) }];
  if (level !== "architecture") {
    crumbs.push({ key: "domains", label: "Domains", onClick: () => go("domain", {}) });
    if (lane && !domain) crumbs.push({ key: "lane", label: `${lane.title} layer`, onClick: () => go("domain", { lane: lane.id }) });
    if (domain) crumbs.push({ key: "domain", label: domain.name, onClick: () => go("entity", { domain: domain.id }) });
    if (table && level === "column") crumbs.push({ key: "table", label: table.label, onClick: () => go("column", { domain: table.domain, table: table.id }) });
  }

  const doExport = useCallback(async (kind: "svg" | "png") => {
    setBusy(kind);
    setExportMsg(null);
    try {
      const { exportLevel } = await import("./exportSvg");
      const out = await exportLevel(kind, layout, model, { prefix: filePrefix, dark });
      setExportMsg({ ok: true, text: `Downloaded ${out.filename}` });
    } catch (e) {
      setExportMsg({ ok: false, text: `Export failed: ${e instanceof Error ? e.message : String(e)}` });
    } finally {
      setBusy(null);
    }
  }, [layout, model, filePrefix, dark]);

  useEffect(() => {
    if (!exportMsg?.ok) return undefined;
    const t = setTimeout(() => setExportMsg(null), 5000);
    return () => clearTimeout(t);
  }, [exportMsg]);

  const derived = [model.derived.domains && "domains (from the data contract)", model.derived.relationships && "relationships (by key names)",
    model.derived.architecture && "architecture (from the data contract)", model.derived.primaryKeys && "some primary keys (leading *_id / *_key)"].filter(Boolean);
  const focusLabel = [focus.lane, focus.domain, focus.table].filter(Boolean).join(" › ");
  const legendLanes = model.lanes.filter((l) => model.tables.some((t) => t.lane === l.id));

  return (
    <div data-testid="erd" data-level={level} data-focus={focusLabel} className={cx("min-w-0", className)}>
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <Segmented<ErLevel> label="Zoom level" testId="erd-level" value={level} onChange={(l) => go(l, focus)}
          options={LEVELS.map((l) => ({ value: l, label: LEVEL_META[l].label, title: LEVEL_META[l].hint }))} />
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          {sourceSlot}
          <Btn variant="ghost" icon={<ZoomOut size={14} aria-hidden />} onClick={zoomOut} disabled={level === "architecture"} data-testid="erd-zoom-out">Zoom out</Btn>
          <Btn variant="ghost" icon={<Maximize2 size={14} aria-hidden />} onClick={() => setFitTick((n) => n + 1)} data-testid="erd-fit">Fit to screen</Btn>
          <Btn icon={<FileCode2 size={14} aria-hidden />} busy={busy === "svg"} disabled={!!busy} onClick={() => void doExport("svg")} data-testid="erd-export-svg"
            title="Download the current level as a vector SVG (logos embedded)">Export SVG</Btn>
          <Btn icon={<FileImage size={14} aria-hidden />} busy={busy === "png"} disabled={!!busy} onClick={() => void doExport("png")} data-testid="erd-export-png"
            title="Download the current level as a 2× PNG">Download PNG</Btn>
        </div>
      </div>
      <nav aria-label="Zoom path" data-testid="erd-breadcrumb" className="mb-2 flex flex-wrap items-center gap-1 text-[length:var(--text-ui-sm,12.5px)]">
        {crumbs.map((c, i) => (
          <span key={c.key} className="inline-flex items-center gap-1">
            {i > 0 && <ChevronRight size={13} className="text-muted-foreground" aria-hidden />}
            {i === crumbs.length - 1
              ? <span aria-current="page" className="font-semibold text-foreground">{c.label}</span>
              : <button type="button" onClick={c.onClick} className="font-medium text-primary hover:underline">{c.label}</button>}
          </span>
        ))}
        <span className="ml-2 hidden text-[length:var(--text-ui-xs,11.5px)] text-muted-foreground md:inline">{LEVEL_META[level].hint}</span>
      </nav>
      {domain && level !== "architecture" && (
        <p data-testid="erd-focus-summary" className="mb-2 text-[length:var(--text-ui-xs,11.5px)] text-muted-foreground">
          <b className="font-semibold text-foreground">{domain.name}.</b> {domain.summary}
        </p>
      )}
      <div className="relative">
      {exportMsg && (
        <span role={exportMsg.ok ? "status" : "alert"} data-testid="erd-export-status"
          className={cx("absolute right-3 top-3 z-10 inline-flex max-w-[30rem] items-center gap-1.5 truncate rounded-md border px-2.5 py-1 text-[length:var(--text-ui-xs,11.5px)] shadow-sm",
            exportMsg.ok ? "border-border bg-card text-muted-foreground" : "border-warning/40 bg-card font-semibold text-warning")}>
          {!exportMsg.ok && <AlertTriangle size={13} aria-hidden />}{exportMsg.text}
        </span>
      )}
      <ErBoundary resetKey={level}>
        <Suspense fallback={<div className="w-full animate-pulse rounded-xl border border-border bg-muted" style={{ height }} />}>
          <AnimatePresence mode="wait" initial={false}>
            <motion.div key={level} initial={{ opacity: 0, scale: still ? 1 : dir.current > 0 ? 0.94 : 1.06 }} animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: still ? 1 : dir.current > 0 ? 1.06 : 0.94 }} transition={{ duration: still ? 0 : 0.26, ease: "easeOut" }}>
              <ErCanvas layout={layout} model={model} dark={dark} height={height} focusKeys={keys} focusRect={rect} focusLabel={focusLabel}
                onActivate={onActivate} fitTick={fitTick} />
            </motion.div>
          </AnimatePresence>
        </Suspense>
      </ErBoundary>
      </div>
      {derived.length > 0 && (
        <p data-testid="erd-derived" className="mt-2 inline-flex items-center gap-1.5 text-[length:var(--text-ui-xs,11.5px)] text-muted-foreground">
          <Info size={13} aria-hidden /> Derived in the browser because the payload did not carry them: {derived.join(", ")}.
        </p>
      )}
      {legend && <Legend level={level} lanes={legendLanes} dark={dark} className="mt-2.5" />}
      <TableDrawer tableId={drawer?.kind === "table" ? drawer.id : null} model={model} onClose={() => setDrawer(null)}
        onOpen={(id) => { const tb = model.tables.find((x) => x.id === id); setFocus({ domain: tb?.domain, table: id }); setDrawer({ kind: "table", id }); }} />
      <ArchDrawer nodeId={drawer?.kind === "arch" ? drawer.id : null} model={model} onClose={() => setDrawer(null)}
        onZoom={(laneId) => { setDrawer(null); go("domain", { lane: laneId }); }} />
    </div>
  );
}

export default ErExplorer;
