// Deterministic layouts for the four zoom levels. One pure function per level computes every rectangle, anchor,
// edge path, end marker and label position, so the interactive canvas (xyflow) and the SVG/PNG export draw exactly
// the same picture (curve / marker / anchor-spreading geometry ported from the IQVIA ERD).
//
// Domains, Entities and Columns share ONE grid: swimlanes are rows (the medallion layers, then Lakebase) and every
// business domain owns a grid column across the lanes it spans (columns are shared first-fit when spans do not
// overlap). A domain box at the Domains level and its entity cells at the Entities level therefore sit in the same
// place, which is what makes "click a domain → zoom into its entities" read as a zoom.
import { relationsOf, type Relation } from "./relations";
import type { ErArchNode, ErDomain, ErFocus, ErLane, ErLevel, ErModel, ErTable } from "./types";

export type Side = "l" | "r" | "t" | "b";
export interface Pt { x: number; y: number }
export interface Rect { x: number; y: number; w: number; h: number }

export const DIMS = {
  boundaryPad: 22, boundaryHeadH: 58,
  laneHeadW: 212, laneHeadWDomain: 176, laneGap: 16, lanePadY: 16, lanePadR: 24, colGap: 40, colGapDomain: 30, laneMinH: 150,
  cellHeadH: 24,
  entity: { nodeW: 232, nodeH: 70, gapY: 12, subGap: 16, maxRows: 4 },
  column: { nodeW: 284, headerH: 42, rowH: 19, footH: 8, gapY: 18, subGap: 64, colGap: 72, maxCellH: 880 },
  domain: { boxW: 276, rowH: 176, inset: 12 },
  ext: { w: 224, chipH: 52, gap: 10, headH: 72, toBoundary: 104 },
  arch: { nodeW: 252, nodeH: 150, gapX: 116, gapY: 92, extW: 232, extH: 82, extGap: 16, toBoundary: 150 },
} as const;

export interface LaneBox extends Rect { key: string; lane: ErLane; row: number; tableCount: number; rows: number | null; headW: number }
export interface CellBox extends Rect { key: string; domain: ErDomain; lane: string }
export interface DomainSegment { lane: ErLane; y: number; h: number; tables: ErTable[] }
export interface DomainBox extends Rect {
  key: string; domain: ErDomain; col: number; rowFrom: number; rowTo: number;
  segments: DomainSegment[]; tables: ErTable[]; rows: number | null; products: string[];
}
export interface TableBox extends Rect { key: string; table: ErTable; lane: ErLane; row: number; col: number; detail: "entity" | "column" }
export interface ArchBox extends Rect { key: string; node: ErArchNode }
export interface ExternalBox extends Rect { key: string; node: ErArchNode }
export interface PanelBox extends Rect { title: string; subtitle: string }
export interface Marker { d: string; fill?: boolean }
export interface EdgeGeom {
  id: string;
  kind: "fk" | "domain" | "external" | "arch";
  /** Node keys ("t:…", "d:…", "a:…", "x:…"). */
  from: string;
  to: string;
  d: string;
  label: string;
  showLabel: boolean;
  labelAt: Pt;
  mid: Pt;
  length: number;
  hue: number;
  sat: number;
  markers: Marker[];
  dashed: boolean;
  count: number;
  relation?: Relation;
  /** Architecture edge kind (read / flow / publish / write). */
  flow?: string;
}
export interface ErLayout {
  level: ErLevel;
  width: number;
  height: number;
  boundary: Rect;
  boundaryTitle: string;
  boundaryNote: string;
  lanes: LaneBox[];
  cells: CellBox[];
  domains: DomainBox[];
  tables: TableBox[];
  arch: ArchBox[];
  externals: ExternalBox[];
  panel: PanelBox | null;
  edges: EdgeGeom[];
}

// ── geometry ────────────────────────────────────────────────────────────────────────────────────────────────
const DIR: Record<Side, Pt> = { l: { x: -1, y: 0 }, r: { x: 1, y: 0 }, t: { x: 0, y: -1 }, b: { x: 0, y: 1 } };
const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));
const r1 = (v: number) => Math.round(v * 10) / 10;
const cx = (r: Rect) => r.x + r.w / 2;
const xOverlap = (a: Rect, b: Rect) => a.x < b.x + b.w && b.x < a.x + a.w;

export function union(rs: Rect[]): Rect | null {
  if (!rs.length) return null;
  const x = Math.min(...rs.map((r) => r.x)), y = Math.min(...rs.map((r) => r.y));
  const x2 = Math.max(...rs.map((r) => r.x + r.w)), y2 = Math.max(...rs.map((r) => r.y + r.h));
  return { x, y, w: x2 - x, h: y2 - y };
}

export interface Curve { d: string; p: [Pt, Pt, Pt, Pt]; at: (t: number) => Pt; length: number }

function bez(p: [Pt, Pt, Pt, Pt]): Curve {
  const [p1, c1, c2, p2] = p;
  const at = (t: number): Pt => {
    const u = 1 - t;
    return {
      x: u * u * u * p1.x + 3 * u * u * t * c1.x + 3 * u * t * t * c2.x + t * t * t * p2.x,
      y: u * u * u * p1.y + 3 * u * u * t * c1.y + 3 * u * t * t * c2.y + t * t * t * p2.y,
    };
  };
  let length = 0;
  let prev = p1;
  for (let i = 1; i <= 16; i++) { const q = at(i / 16); length += Math.hypot(q.x - prev.x, q.y - prev.y); prev = q; }
  const d = `M${r1(p1.x)},${r1(p1.y)} C${r1(c1.x)},${r1(c1.y)} ${r1(c2.x)},${r1(c2.y)} ${r1(p2.x)},${r1(p2.y)}`;
  return { d, p, at, length };
}

/** Cubic bezier that leaves p1 perpendicular to side s1 and enters p2 perpendicular to side s2. */
export function curve(p1: Pt, s1: Side, p2: Pt, s2: Side): Curve {
  const d1 = DIR[s1], d2 = DIR[s2];
  const dx = Math.abs(p2.x - p1.x), dy = Math.abs(p2.y - p1.y);
  let c1: Pt, c2: Pt;
  if (s1 === s2 && (s1 === "l" || s1 === "r")) {
    const k = 36 + dy * 0.14;
    const edge = s1 === "r" ? Math.max(p1.x, p2.x) : Math.min(p1.x, p2.x);
    c1 = { x: edge + d1.x * k, y: p1.y };
    c2 = { x: edge + d1.x * k, y: p2.y };
  } else {
    const k = clamp(Math.hypot(dx, dy) * 0.42, 30, 280);
    c1 = { x: p1.x + d1.x * k, y: p1.y + d1.y * k };
    c2 = { x: p2.x + d2.x * k, y: p2.y + d2.y * k };
  }
  return bez([p1, c1, c2, p2]);
}

/** An arch above two boxes on one row (both ends on their top side), clear of the boxes in between. */
export function arch(p1: Pt, p2: Pt): Curve {
  const h = Math.min(70, 44 + Math.abs(p2.x - p1.x) * 0.03);
  const top = Math.min(p1.y, p2.y) - h;
  return bez([p1, { x: p1.x, y: top }, { x: p2.x, y: top }, p2]);
}

/** A point on the curve near its middle that is not inside any box (labels and count pills stay readable). */
export function clearPoint(c: Curve, boxes: Rect[], prefer = 0.5, margin = 8): Pt {
  const ts = [prefer];
  for (let d = 0.04; d <= 0.44; d += 0.04) ts.push(prefer - d, prefer + d);
  const inside = (p: Pt) => boxes.some((b) => p.x > b.x - margin && p.x < b.x + b.w + margin && p.y > b.y - margin && p.y < b.y + b.h + margin);
  for (const t of ts) {
    const p = c.at(t);
    if (!inside(p)) return p;
  }
  return c.at(prefer);
}

/** ERD end markers: crow's foot for "many", a bar for "one". `p` sits on the node edge, `s` faces outward. */
export function endMarker(p: Pt, s: Side, many: boolean): Marker {
  const d = DIR[s];
  const perp = { x: d.y === 0 ? 0 : 1, y: d.y === 0 ? 1 : 0 };
  if (many) {
    const q = { x: p.x + d.x * 12, y: p.y + d.y * 12 };
    const a = { x: p.x + perp.x * 5.5, y: p.y + perp.y * 5.5 };
    const b = { x: p.x - perp.x * 5.5, y: p.y - perp.y * 5.5 };
    return { d: `M${r1(q.x)},${r1(q.y)} L${r1(a.x)},${r1(a.y)} M${r1(q.x)},${r1(q.y)} L${r1(p.x)},${r1(p.y)} M${r1(q.x)},${r1(q.y)} L${r1(b.x)},${r1(b.y)}` };
  }
  const m = { x: p.x + d.x * 8, y: p.y + d.y * 8 };
  return { d: `M${r1(m.x + perp.x * 5.5)},${r1(m.y + perp.y * 5.5)} L${r1(m.x - perp.x * 5.5)},${r1(m.y - perp.y * 5.5)}` };
}

/** A filled arrowhead pointing INTO the node at `p` (architecture flows). */
export function arrowHead(p: Pt, s: Side): Marker {
  const d = DIR[s];
  const perp = { x: d.y === 0 ? 0 : 1, y: d.y === 0 ? 1 : 0 };
  const base = { x: p.x + d.x * 10, y: p.y + d.y * 10 };
  return { fill: true, d: `M${r1(p.x)},${r1(p.y)} L${r1(base.x + perp.x * 5)},${r1(base.y + perp.y * 5)} L${r1(base.x - perp.x * 5)},${r1(base.y - perp.y * 5)} Z` };
}

// ── table nodes ─────────────────────────────────────────────────────────────────────────────────────────────
export function tableHeight(t: ErTable, detail: "entity" | "column"): number {
  if (detail === "entity") return DIMS.entity.nodeH;
  const D = DIMS.column;
  return D.headerH + Math.max(1, t.columns.length) * D.rowH + D.footH;
}

/** y (absolute) of a column row's centre, or of the header when the column is not drawn. */
export function rowAnchorY(box: TableBox, column: string | undefined): number {
  if (box.detail === "entity") return box.y + box.h / 2;
  const D = DIMS.column;
  const i = column ? box.table.columns.findIndex((c) => c.name === column) : -1;
  if (i < 0) return box.y + D.headerH / 2;
  return box.y + D.headerH + i * D.rowH + D.rowH / 2;
}

// ── the shared grid (lanes × domain columns) ───────────────────────────────────────────────────────────────
export interface Grid {
  lanes: ErLane[];
  rowOf: Map<string, number>;
  colOf: Map<string, number>;
  spans: Map<string, [number, number]>;
  ncols: number;
  tablesOf: Map<string, ErTable[]>;
  cell: (domain: string, lane: string) => ErTable[];
}

export function gridOf(model: ErModel): Grid {
  const byId = new Map(model.tables.map((t) => [t.id, t]));
  const used = new Set(model.tables.map((t) => t.lane));
  const lanes = model.lanes.filter((l) => used.has(l.id));
  const rowOf = new Map(lanes.map((l, i) => [l.id, i]));
  const tablesOf = new Map<string, ErTable[]>();
  const spans = new Map<string, [number, number]>();
  const colOf = new Map<string, number>();
  const occupied: [number, number][][] = [];
  for (const d of model.domains) {
    const ts = d.tables.map((id) => byId.get(id)).filter((t): t is ErTable => !!t && rowOf.has(t.lane));
    tablesOf.set(d.id, ts);
    if (!ts.length) continue;
    const rs = ts.map((t) => rowOf.get(t.lane)!);
    const span: [number, number] = [Math.min(...rs), Math.max(...rs)];
    spans.set(d.id, span);
    let c = 0;
    while (occupied[c]?.some(([a, b]) => a <= span[1] && span[0] <= b)) c++;
    (occupied[c] ??= []).push(span);
    colOf.set(d.id, c);
  }
  const cell = (domain: string, lane: string) => (tablesOf.get(domain) ?? []).filter((t) => t.lane === lane);
  return { lanes, rowOf, colOf, spans, ncols: Math.max(1, occupied.length), tablesOf, cell };
}

/** Stack a cell's tables into sub-columns: entities four deep; columns as few sub-columns as keep it under maxCellH. */
export function packCell(ts: ErTable[], detail: "entity" | "column"): ErTable[][] {
  if (!ts.length) return [];
  if (detail === "entity") {
    const k = Math.ceil(ts.length / DIMS.entity.maxRows);
    const per = Math.ceil(ts.length / k);
    return Array.from({ length: k }, (_, i) => ts.slice(i * per, (i + 1) * per)).filter((c) => c.length);
  }
  const D = DIMS.column;
  for (let k = 1; k <= ts.length; k++) {
    const cols: ErTable[][] = Array.from({ length: k }, () => []);
    const hs = cols.map(() => 0);
    for (const t of ts) {
      let best = 0;
      for (let i = 1; i < k; i++) if (hs[i] < hs[best] - 0.5) best = i;
      cols[best].push(t);
      hs[best] += tableHeight(t, "column") + D.gapY;
    }
    if (Math.max(...hs) - D.gapY <= D.maxCellH || k === ts.length) return cols.filter((c) => c.length);
  }
  return [ts];
}

function sumRows(ts: ErTable[]): number | null {
  if (!ts.length) return 0;
  return ts.some((t) => t.rowCount === null) ? null : ts.reduce((n, t) => n + (t.rowCount ?? 0), 0);
}

function productsOf(ts: ErTable[], lanes: ErLane[]): string[] {
  const out: string[] = [];
  for (const t of ts) for (const p of lanes.find((l) => l.id === t.lane)?.products ?? []) if (p !== "delta-lake" && !out.includes(p)) out.push(p);
  return out;
}

interface Endpoint { node: string; rect: Rect; side: Side; columns?: string[]; many?: boolean }
type Spanned = Rect & { r0: number; r1: number };

function pickSides(a: Spanned, b: Spanned): [Side, Side] {
  const sameRow = a.r0 <= b.r1 && b.r0 <= a.r1;
  if (!sameRow) {
    const up = a.r0 > b.r1;
    const sa: Side = up ? "t" : "b";
    const acx = cx(a);
    const sb: Side = acx < b.x ? "l" : acx > b.x + b.w ? "r" : up ? "b" : "t";
    return [sa, sb];
  }
  if (!xOverlap(a, b)) return cx(a) < cx(b) ? ["r", "l"] : ["l", "r"];
  return ["r", "r"];
}

/**
 * Resolve endpoint coordinates. Column-detail side anchors sit on their column's row; every other end shares its
 * node side with its siblings, ordered by where the partner is (fewer crossings).
 */
function spreadAnchors(pairs: [Endpoint, Endpoint][], tableBoxes: Map<string, TableBox>): Map<Endpoint, Pt> {
  const out = new Map<Endpoint, Pt>();
  const groups = new Map<string, { ep: Endpoint; partner: Rect }[]>();
  for (const [a, b] of pairs) {
    for (const [ep, other] of [[a, b], [b, a]] as const) {
      const box = tableBoxes.get(ep.node);
      if (box && box.detail === "column" && (ep.side === "l" || ep.side === "r")) {
        out.set(ep, { x: ep.side === "l" ? box.x : box.x + box.w, y: rowAnchorY(box, ep.columns?.[0]) });
        continue;
      }
      const key = `${ep.node}|${ep.side}`;
      groups.set(key, [...(groups.get(key) ?? []), { ep, partner: other.rect }]);
    }
  }
  for (const list of groups.values()) {
    const r = list[0].ep.rect;
    const vertical = list[0].ep.side === "t" || list[0].ep.side === "b";
    list.sort((p, q) => (vertical ? cx(p.partner) - cx(q.partner) : (p.partner.y + p.partner.h / 2) - (q.partner.y + q.partner.h / 2)));
    const n = list.length;
    if (vertical && r.w > 700) {
      let floor = r.x + 24;
      for (const { ep, partner } of list) {
        const x = Math.max(floor, clamp(cx(partner), r.x + 24, r.x + r.w - 24));
        floor = x + 16;
        out.set(ep, { x, y: ep.side === "t" ? r.y : r.y + r.h });
      }
      continue;
    }
    list.forEach(({ ep }, i) => {
      const f = n === 1 ? 0.5 : 0.2 + (0.6 * i) / (n - 1);
      if (vertical) out.set(ep, { x: r.x + r.w * f, y: ep.side === "t" ? r.y : r.y + r.h });
      else out.set(ep, { x: ep.side === "l" ? r.x : r.x + r.w, y: r.y + r.h * f });
    });
  }
  return out;
}

function blankEdge(id: string, kind: EdgeGeom["kind"], from: string, to: string, label: string, hue: number, sat: number): EdgeGeom {
  return { id, kind, from, to, d: "", label, showLabel: false, labelAt: { x: 0, y: 0 }, mid: { x: 0, y: 0 }, length: 0,
    hue, sat, markers: [], dashed: false, count: 1 };
}

const EXT_HUE = { hue: 229, sat: 70 };

// ── Domains / Entities / Columns ────────────────────────────────────────────────────────────────────────────
function layoutGrid(model: ErModel, level: "domain" | "entity" | "column"): ErLayout {
  const g = gridOf(model);
  const D = DIMS;
  const detail = level === "domain" ? null : level;
  const nodeW = detail === "column" ? D.column.nodeW : D.entity.nodeW;
  const subGap = detail === "column" ? D.column.subGap : D.entity.subGap;
  const gapY = detail === "column" ? D.column.gapY : D.entity.gapY;
  const tableIds = new Set(model.tables.map((t) => t.id));
  const exts = model.architecture.nodes.filter((n) => n.zone === "outside" && n.targets.some((t) => tableIds.has(t)));
  const bx = exts.length ? D.ext.w + D.ext.toBoundary : 0;
  const by = 0;
  const innerX = bx + D.boundaryPad;
  const innerY = by + D.boundaryHeadH;
  const headW = level === "domain" ? D.laneHeadWDomain : D.laneHeadW;
  const colGap = level === "domain" ? D.colGapDomain : level === "column" ? D.column.colGap : D.colGap;
  const gridX = innerX + headW;

  const colW: number[] = Array.from({ length: g.ncols }, () => (level === "domain" ? D.domain.boxW : nodeW));
  const laneH: number[] = g.lanes.map(() => (level === "domain" ? D.domain.rowH : D.laneMinH));
  const packs = new Map<string, { cols: ErTable[][]; w: number; h: number }>();
  if (detail) {
    for (const d of model.domains) {
      const c = g.colOf.get(d.id);
      if (c === undefined) continue;
      for (const lane of g.lanes) {
        const ts = g.cell(d.id, lane.id);
        if (!ts.length) continue;
        const cols = packCell(ts, detail);
        const w = cols.length * nodeW + (cols.length - 1) * subGap;
        const h = D.cellHeadH + Math.max(...cols.map((col) => col.reduce((n, t) => n + tableHeight(t, detail) + gapY, -gapY)));
        packs.set(`${d.id}|${lane.id}`, { cols, w, h });
        colW[c] = Math.max(colW[c], w);
        const r = g.rowOf.get(lane.id)!;
        laneH[r] = Math.max(laneH[r], h + 2 * D.lanePadY);
      }
    }
  }
  const colX: number[] = [];
  colW.reduce((x, w, i) => { colX[i] = x; return x + w + colGap; }, gridX);
  const laneY: number[] = [];
  laneH.reduce((y, h, i) => { laneY[i] = y; return y + h + D.laneGap; }, innerY);
  const gridW = colW.reduce((n, w) => n + w, 0) + (g.ncols - 1) * colGap;
  const laneW = headW + gridW + D.lanePadR;
  const lastY = g.lanes.length ? laneY[g.lanes.length - 1] + laneH[g.lanes.length - 1] : innerY;
  const boundary: Rect = { x: bx, y: by, w: laneW + 2 * D.boundaryPad, h: lastY - by + D.boundaryPad };

  const lanes: LaneBox[] = g.lanes.map((lane, r) => {
    const ts = model.tables.filter((t) => t.lane === lane.id);
    return { key: `l:${lane.id}`, lane, row: r, tableCount: ts.length, rows: sumRows(ts), headW, x: innerX, y: laneY[r], w: laneW, h: laneH[r] };
  });

  const domains: DomainBox[] = [];
  const tables: TableBox[] = [];
  const cells: CellBox[] = [];
  for (const d of model.domains) {
    const c = g.colOf.get(d.id);
    const span = g.spans.get(d.id);
    if (c === undefined || !span) continue;
    const ts = g.tablesOf.get(d.id) ?? [];
    if (level === "domain") {
      const y = laneY[span[0]] + D.domain.inset;
      const h = laneY[span[1]] + laneH[span[1]] - D.domain.inset - y;
      const segments: DomainSegment[] = [];
      for (let r = span[0]; r <= span[1]; r++) {
        const lt = g.cell(d.id, g.lanes[r].id);
        if (lt.length) segments.push({ lane: g.lanes[r], y: laneY[r], h: laneH[r], tables: lt });
      }
      domains.push({ key: `d:${d.id}`, domain: d, col: c, rowFrom: span[0], rowTo: span[1], segments, tables: ts, rows: sumRows(ts),
        products: productsOf(ts, g.lanes), x: colX[c], y, w: D.domain.boxW, h });
      continue;
    }
    for (const lane of g.lanes) {
      const pk = packs.get(`${d.id}|${lane.id}`);
      if (!pk) continue;
      const r = g.rowOf.get(lane.id)!;
      const x0 = colX[c];
      const y0 = laneY[r] + D.lanePadY;
      cells.push({ key: `c:${d.id}|${lane.id}`, domain: d, lane: lane.id, x: x0, y: y0, w: pk.w, h: D.cellHeadH });
      pk.cols.forEach((col, i) => {
        let y = y0 + D.cellHeadH;
        for (const t of col) {
          const h = tableHeight(t, detail!);
          tables.push({ key: `t:${t.id}`, table: t, lane, row: r, col: c, detail: detail!, x: x0 + i * (nodeW + subGap), y, w: nodeW, h });
          y += h + gapY;
        }
      });
    }
  }

  // outside systems (left panel) next to the first thing they feed
  const tableBox = new Map(tables.map((t) => [t.key, t]));
  const domainOfTable = new Map<string, DomainBox>();
  for (const d of domains) for (const t of d.tables) domainOfTable.set(t.id, d);
  const targetRect = (id: string): Rect | undefined => tableBox.get(`t:${id}`) ?? domainOfTable.get(id);
  let panel: PanelBox | null = null;
  const externals: ExternalBox[] = [];
  if (exts.length) {
    panel = { x: 0, y: boundary.y, w: D.ext.w, h: boundary.h, title: "Systems of record", subtitle: "Outside the app boundary · read-only link" };
    const top = panel.y + D.ext.headH;
    const bottom = panel.y + panel.h - 12;
    const chipH = D.ext.chipH;
    const wanted = exts.map((n, i) => {
      const rs = n.targets.map(targetRect).filter((r): r is Rect => !!r);
      const ty = rs.length ? Math.min(...rs.map((r) => r.y + Math.min(r.h, 44) / 2)) : top;
      return { n, i, ty };
    }).sort((a, b) => a.ty - b.ty || a.i - b.i);
    let y = top;
    const ys = wanted.map((w) => { const v = Math.max(y, w.ty - chipH / 2); y = v + chipH + D.ext.gap; return v; });
    if (ys.length && ys[ys.length - 1] + chipH > bottom) {
      for (let i = ys.length - 1, lim = bottom - chipH; i >= 0; i--) { ys[i] = Math.min(ys[i], lim); lim = ys[i] - chipH - D.ext.gap; }
      for (let i = 0, floor = top; i < ys.length; i++) { ys[i] = Math.max(ys[i], floor); floor = ys[i] + chipH + 4; }
    }
    wanted.forEach((w, i) => externals.push({ key: `x:${w.n.id}`, node: w.n, x: 12, y: ys[i], w: D.ext.w - 24, h: chipH }));
  }

  // edges
  const ends: { e: EdgeGeom; a: Endpoint; b: Endpoint; rel?: Relation; ext?: boolean }[] = [];
  const rels = relationsOf(model);
  const laneHue = (laneId: string) => g.lanes.find((l) => l.id === laneId) ?? { hue: 229, sat: 40 };
  if (level === "domain") {
    const dom = new Map(domains.map((d) => [d.domain.id, d]));
    const domOf = new Map<string, string>();
    for (const d of domains) for (const t of d.tables) domOf.set(t.id, d.domain.id);
    const agg = new Map<string, { a: string; b: string; rels: Relation[] }>();
    for (const r of rels) {
      const a = domOf.get(r.from.table), b = domOf.get(r.to.table);
      if (!a || !b || a === b) continue;
      const k = `${a}>${b}`;
      const cur = agg.get(k) ?? { a, b, rels: [] };
      cur.rels.push(r);
      agg.set(k, cur);
    }
    for (const [k, v] of agg) {
      const A = dom.get(v.a)!, B = dom.get(v.b)!;
      const [sa, sb] = pickSides({ ...A, r0: A.rowFrom, r1: A.rowTo }, { ...B, r0: B.rowFrom, r1: B.rowTo });
      const keys = [...new Set(v.rels.flatMap((r) => r.from.columns))];
      const label = v.rels.length === 1 ? v.rels[0].label : `${v.rels.length} keys · ${keys.slice(0, 3).join(", ")}${keys.length > 3 ? "…" : ""}`;
      const tint = laneHue(A.segments[0]?.lane.id ?? "");
      const e = blankEdge(`dom-${k}`, "domain", A.key, B.key, label, tint.hue, tint.sat);
      e.count = v.rels.length;
      ends.push({ e, a: { node: A.key, rect: A, side: sa, many: true }, b: { node: B.key, rect: B, side: sb, many: false } });
    }
  } else {
    for (const rel of rels) {
      const a = tableBox.get(`t:${rel.from.table}`), b = tableBox.get(`t:${rel.to.table}`);
      if (!a || !b) continue;
      const [sa, sb] = rel.self ? (["r", "r"] as Side[]) : pickSides({ ...a, r0: a.row, r1: a.row }, { ...b, r0: b.row, r1: b.row });
      const e = blankEdge(rel.id, "fk", a.key, b.key, rel.label, a.lane.hue, a.lane.sat);
      ends.push({ e, rel, a: { node: a.key, rect: a, side: sa, columns: rel.from.columns, many: rel.fromMany },
        b: { node: b.key, rect: b, side: sb, columns: rel.to.columns, many: rel.toMany } });
    }
  }
  for (const x of externals) {
    const seen = new Set<string>();
    for (const t of x.node.targets) {
      const target = level === "domain" ? domainOfTable.get(t) : tableBox.get(`t:${t}`);
      if (!target || seen.has(target.key)) continue;
      seen.add(target.key);
      const e = blankEdge(`ext-${x.node.id}-${target.key}`, "external", x.key, target.key, "read-only link", EXT_HUE.hue, EXT_HUE.sat);
      ends.push({ e, ext: true, a: { node: x.key, rect: x, side: "r" }, b: { node: target.key, rect: target, side: "l" } });
    }
  }
  const points = spreadAnchors(ends.map((x) => [x.a, x.b] as [Endpoint, Endpoint]), tableBox);
  const edges: EdgeGeom[] = [];
  const obstacles: Rect[] = level === "domain" ? domains : tables;
  for (const { e, a, b, rel, ext } of ends) {
    const p1 = points.get(a)!, p2 = points.get(b)!;
    const c = curve(p1, a.side, p2, b.side);
    e.d = c.d;
    e.length = c.length;
    e.mid = c.at(0.5);
    e.labelAt = ext ? c.at(clamp(64 / Math.max(1, c.length), 0.04, 0.5)) : clearPoint(c, obstacles);
    e.relation = rel;
    e.markers = ext ? [] : [endMarker(p1, a.side, !!a.many), endMarker(p2, b.side, !!b.many)];
    e.dashed = !!ext;
    e.showLabel = ext ? false : level === "column";
    edges.push(e);
  }

  const width = Math.max(boundary.x + boundary.w, ...externals.map((e) => e.x + e.w)) + 4;
  const height = Math.max(boundary.y + boundary.h, panel ? panel.y + panel.h : 0) + 4;
  return { level, width, height, boundary, boundaryTitle: model.boundary, boundaryNote: model.boundaryNote, lanes, cells, domains, tables,
    arch: [], externals, panel, edges };
}

// ── Architecture ────────────────────────────────────────────────────────────────────────────────────────────
function layoutArchitecture(model: ErModel): ErLayout {
  const A = DIMS.arch;
  const D = DIMS;
  const outside = model.architecture.nodes.filter((n) => n.zone === "outside").sort((a, b) => a.row - b.row || a.col - b.col);
  const inside = model.architecture.nodes.filter((n) => n.zone === "inside");
  const bx = outside.length ? A.extW + A.toBoundary : 0;
  const innerX = bx + D.boundaryPad + 8;
  const innerY = D.boundaryHeadH + 10;
  const minCol = inside.length ? Math.min(...inside.map((n) => n.col)) : 1;
  const minRow = inside.length ? Math.min(...inside.map((n) => n.row)) : 0;
  const boxes: ArchBox[] = inside.map((n) => ({ key: `a:${n.id}`, node: n, w: A.nodeW, h: A.nodeH,
    x: innerX + (n.col - minCol) * (A.nodeW + A.gapX), y: innerY + (n.row - minRow) * (A.nodeH + A.gapY) }));
  const stackH = outside.length * (A.extH + A.extGap) - A.extGap;
  const insideRight = boxes.length ? Math.max(...boxes.map((b) => b.x + b.w)) : innerX + A.nodeW;
  const insideBottom = boxes.length ? Math.max(...boxes.map((b) => b.y + b.h)) : innerY + A.nodeH;
  const h = Math.max(insideBottom + D.boundaryPad + 10, innerY + stackH + D.boundaryPad);
  const boundary: Rect = { x: bx, y: 0, w: insideRight + D.boundaryPad + 8 - bx, h };
  const y0 = innerY + Math.max(0, (h - D.boundaryPad - innerY - stackH) / 2);
  const outBoxes: ArchBox[] = outside.map((n, i) => ({ key: `a:${n.id}`, node: n, x: 0, y: y0 + i * (A.extH + A.extGap), w: A.extW, h: A.extH }));
  const all = [...outBoxes, ...boxes];
  const byId = new Map(all.map((b) => [b.node.id, b]));

  const ends: { e: EdgeGeom; a: Endpoint; b: Endpoint; arched: boolean; ext: boolean }[] = [];
  for (const ed of model.architecture.edges) {
    const a = byId.get(ed.from), b = byId.get(ed.to);
    if (!a || !b) continue;
    let sa: Side, sb: Side;
    let arched = false;
    const ext = a.node.zone === "outside";
    if (ext) { sa = "r"; sb = "l"; }
    else if (Math.abs(a.y - b.y) < 1) {
      const between = boxes.some((o) => o !== a && o !== b && Math.abs(o.y - a.y) < 1 && o.x > Math.min(a.x, b.x) && o.x < Math.max(a.x, b.x));
      if (between) { sa = "t"; sb = "t"; arched = true; } else [sa, sb] = a.x < b.x ? ["r", "l"] : ["l", "r"];
    } else if (Math.abs(a.x - b.x) < 1) [sa, sb] = a.y < b.y ? ["b", "t"] : ["t", "b"];
    else [sa, sb] = a.x < b.x ? ["r", "l"] : ["l", "r"];
    const tint = ext ? EXT_HUE : ed.kind === "write" ? { hue: 183, sat: 70 } : ed.kind === "publish" ? { hue: 207, sat: 68 } : { hue: 229, sat: 55 };
    const e = blankEdge(ed.id, ext ? "external" : "arch", a.key, b.key, ed.label, tint.hue, tint.sat);
    e.flow = ed.kind;
    ends.push({ e, arched, ext, a: { node: a.key, rect: a, side: sa }, b: { node: b.key, rect: b, side: sb } });
  }
  const points = spreadAnchors(ends.map((x) => [x.a, x.b] as [Endpoint, Endpoint]), new Map());
  const edges: EdgeGeom[] = [];
  for (const { e, a, b, arched, ext } of ends) {
    const p1 = points.get(a)!, p2 = points.get(b)!;
    const c = arched ? arch(p1, p2) : curve(p1, a.side, p2, b.side);
    e.d = c.d;
    e.length = c.length;
    e.mid = c.at(0.5);
    e.labelAt = ext ? c.at(clamp(80 / Math.max(1, c.length), 0.05, 0.5)) : clearPoint(c, all, 0.5, 4);
    e.markers = [arrowHead(p2, b.side)];
    e.dashed = ext;
    e.showLabel = true;
    edges.push(e);
  }
  const width = boundary.x + boundary.w + 4;
  const height = Math.max(boundary.y + boundary.h, ...outBoxes.map((b) => b.y + b.h)) + 4;
  return { level: "architecture", width, height, boundary, boundaryTitle: model.boundary, boundaryNote: model.boundaryNote,
    lanes: [], cells: [], domains: [], tables: [], arch: all, externals: [], panel: null, edges };
}

export function layoutEr(model: ErModel, level: ErLevel): ErLayout {
  return level === "architecture" ? layoutArchitecture(model) : layoutGrid(model, level);
}

// ── hover / focus ───────────────────────────────────────────────────────────────────────────────────────────
/** Everything a node touches (hover trace). */
export function neighbours(layout: ErLayout, key: string): { nodes: Set<string>; edges: Set<string> } {
  const nodes = new Set<string>([key]);
  const edges = new Set<string>();
  for (const e of layout.edges) {
    if (e.from === key || e.to === key) { edges.add(e.id); nodes.add(e.from); nodes.add(e.to); }
  }
  return { nodes, edges };
}

/** Node keys to keep bright and the rectangle to zoom to for a focus (null rect = fit the whole level). */
export function focusOf(layout: ErLayout, focus: ErFocus): { keys: Set<string> | null; rect: Rect | null } {
  const pad = (r: Rect | null, p: number): Rect | null => (r ? { x: r.x - p, y: r.y - p, w: r.w + 2 * p, h: r.h + 2 * p } : null);
  if (layout.level === "architecture") {
    const n = focus.lane ? layout.arch.find((b) => b.node.lane === focus.lane) : undefined;
    return { keys: n ? new Set([n.key]) : null, rect: null };
  }
  if (layout.level === "domain") {
    if (focus.domain) {
      const d = layout.domains.find((x) => x.domain.id === focus.domain);
      return { keys: d ? neighbours(layout, d.key).nodes : null, rect: null };
    }
    if (focus.lane) {
      const lane = layout.lanes.find((l) => l.lane.id === focus.lane);
      const ds = layout.domains.filter((d) => d.segments.some((s) => s.lane.id === focus.lane));
      if (!lane) return { keys: null, rect: null };
      return { keys: new Set([lane.key, ...ds.map((d) => d.key)]), rect: pad(union([lane, ...ds]), 24) };
    }
    return { keys: null, rect: null };
  }
  if (focus.table) {
    const t = layout.tables.find((x) => x.table.id === focus.table);
    if (t) {
      const keys = neighbours(layout, t.key).nodes;
      if (layout.level === "column") {
        const w = Math.max(t.w + 900, 1180), h = Math.max(t.h + 160, 660);
        return { keys, rect: { x: t.x + t.w / 2 - w / 2, y: t.y - 60, w, h } };
      }
      const dom = layout.tables.filter((x) => x.table.domain === t.table.domain);
      return { keys, rect: pad(union(dom), 40) };
    }
  }
  if (focus.domain) {
    const ts = layout.tables.filter((x) => x.table.domain === focus.domain);
    const cs = layout.cells.filter((c) => c.domain.id === focus.domain);
    if (ts.length) return { keys: new Set([...ts.map((t) => t.key), ...cs.map((c) => c.key)]), rect: pad(union([...ts, ...cs]), 40) };
  }
  if (focus.lane) {
    const lane = layout.lanes.find((l) => l.lane.id === focus.lane);
    if (lane) return { keys: new Set([lane.key, ...layout.tables.filter((t) => t.lane.id === focus.lane).map((t) => t.key)]), rect: pad(lane, 20) };
  }
  return { keys: null, rect: null };
}
