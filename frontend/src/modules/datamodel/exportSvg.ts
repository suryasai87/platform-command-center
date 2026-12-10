// Client-side export of the current level (ported from the IQVIA ERD): a self-contained SVG drawn from the same
// layout as the canvas (logos embedded as data URIs, fonts from the system stack) and a PNG rasterised from that SVG
// on a <canvas> at 2×. No DOM capture, so the canvas is never tainted and the output is identical in every browser.
import { LEGEND_PRODUCTS, PRODUCTS } from "./config";
import {
  DIMS, type ArchBox, type CellBox, type DomainBox, type ErLayout, type ExternalBox, type LaneBox, type PanelBox, type TableBox,
} from "./layout";
import { LOGO_URL } from "./logos";
import { FRAME, fitText, labelBox, lanePaint, monogram, shortType, textWidth, wrapText } from "./paint";
import { fkTargetsOf, relationsOf } from "./relations";
import { LEVEL_META, type ErModel } from "./types";

export interface ExportOptions {
  dark?: boolean;
  /** SMIL dots that ride the lines (SVG only; a PNG gets static dots at mid-line). */
  animated?: boolean;
  /** logo name → data URI (see loadLogoDataUris). Missing logos draw a monogram. */
  logos?: Record<string, string>;
  title?: string;
  subtitle?: string;
  legend?: boolean;
  /** internal: logos referenced by this render (each is embedded once as a <symbol>). */
  used?: Set<string>;
}

const SANS = "Inter, 'Public Sans', -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif";
const MONO = "'DM Mono', 'SF Mono', Menlo, Consolas, monospace";
const MARGIN = 28;
const TITLE_H = 74;
const LEGEND_H = 96;

export function escapeXml(s: string): string {
  return s.replace(/[<>&"']/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&apos;" }[c]!));
}

type Attrs = Record<string, string | number | undefined | null | false>;
const r = (v: number) => Math.round(v * 10) / 10;
function el(tag: string, attrs: Attrs, children = ""): string {
  const a = Object.entries(attrs).filter(([, v]) => v !== undefined && v !== null && v !== false)
    .map(([k, v]) => `${k}="${escapeXml(String(typeof v === "number" ? r(v) : v))}"`).join(" ");
  return children ? `<${tag} ${a}>${children}</${tag}>` : `<${tag} ${a}/>`;
}
function text(x: number, y: number, s: string, a: Attrs = {}): string {
  return el("text", { x, y, "font-family": SANS, ...a }, escapeXml(s));
}

interface Surface { bg: string; card: string; fg: string; muted: string; border: string; soft: string }

/** Theme surfaces from the live CSS tokens (falls back to the light defaults, e.g. in tests). */
export function surfaces(dark: boolean): Surface {
  const fallback: Surface = dark
    ? { bg: "hsl(228 60% 7%)", card: "hsl(228 48% 11%)", fg: "hsl(213 40% 97%)", muted: "hsl(216 28% 76%)", border: "hsl(226 32% 22%)", soft: "hsl(228 34% 15%)" }
    : { bg: "hsl(210 20% 96%)", card: "hsl(0 0% 100%)", fg: "hsl(206 43% 16%)", muted: "hsl(208 14% 38%)", border: "hsl(210 20% 87%)", soft: "hsl(210 20% 95%)" };
  if (typeof document === "undefined" || typeof getComputedStyle !== "function") return fallback;
  const root = document.documentElement;
  if (root.classList.contains("dark") !== dark) return fallback;
  const cs = getComputedStyle(root);
  const tok = (name: string, d: string) => { const v = cs.getPropertyValue(name).trim(); return v ? `hsl(${v})` : d; };
  return { bg: tok("--background", fallback.bg), card: tok("--card", fallback.card), fg: tok("--foreground", fallback.fg),
    muted: tok("--muted-foreground", fallback.muted), border: tok("--border", fallback.border), soft: tok("--muted", fallback.soft) };
}

function logo(name: string, x: number, y: number, size: number, o: ExportOptions, label?: string): string {
  const uri = o.logos?.[name];
  const pad = Math.max(2, Math.round(size * 0.14));
  const bg = el("rect", { x: x - pad, y: y - pad, width: size + pad * 2, height: size + pad * 2, rx: 5, fill: "#ffffff", stroke: "rgba(0,0,0,0.08)" });
  if (uri) {
    o.used?.add(name);
    return bg + el("use", { href: `#lg-${name}`, "xlink:href": `#lg-${name}`, x, y, width: size, height: size });
  }
  return bg + text(x + size / 2, y + size * 0.68, monogram(label ?? PRODUCTS[name]?.label ?? name), { "text-anchor": "middle", "font-size": Math.round(size * 0.5), "font-weight": 700, fill: "#14325c" });
}

function productPill(k: string, x: number, y: number, o: ExportOptions, s: Surface): { svg: string; w: number } {
  const label = PRODUCTS[k]?.label ?? k;
  const w = 26 + textWidth(label, 10.5, false, true) + 8;
  const svg = el("rect", { x, y, width: w, height: 20, rx: 10, fill: s.card, stroke: s.border })
    + logo(k, x + 4, y + 3.5, 13, o) + text(x + 24, y + 14, label, { "font-size": 10.5, "font-weight": 600, fill: s.fg });
  return { svg, w };
}

function boundarySvg(L: ErLayout, o: ExportOptions, s: Surface): string {
  const b = L.boundary;
  const f = FRAME.databricks(!!o.dark);
  let out = el("rect", { x: b.x, y: b.y, width: b.w, height: b.h, rx: 24, fill: f.fill, stroke: f.stroke, "stroke-width": 2, "stroke-dasharray": "9 7" });
  out += logo("databricks", b.x + 26, b.y + 18, 20, o);
  out += text(b.x + 58, b.y + 33, L.boundaryTitle, { "font-size": 16, "font-weight": 700, fill: f.text });
  out += text(b.x + 58 + textWidth(L.boundaryTitle, 16, false, true) + 10, b.y + 33, L.boundaryNote, { "font-size": 13, fill: s.muted });
  return out;
}

function laneSvg(l: LaneBox, o: ExportOptions, s: Surface): string {
  const p = lanePaint(l.lane.hue, l.lane.sat, !!o.dark);
  const x0 = l.x + 16;
  const hw = l.headW;
  let out = el("rect", { x: l.x, y: l.y, width: l.w, height: l.h, rx: 16, fill: p.bg, stroke: p.border });
  out += el("line", { x1: l.x + hw, x2: l.x + hw, y1: l.y + 1, y2: l.y + l.h - 1, stroke: p.border });
  out += text(x0, l.y + 28, fitText(l.lane.title, hw - 28, 16, false, true), { "font-size": 16, "font-weight": 700, fill: p.title });
  const tag = l.lane.tag.toUpperCase();
  const tagW = textWidth(tag, 10, false, true) + 14;
  out += el("rect", { x: x0, y: l.y + 37, width: tagW, height: 16, rx: 8, fill: "none", stroke: p.border });
  out += text(x0 + tagW / 2, l.y + 48.5, tag, { "font-size": 10, "font-weight": 700, fill: p.title, "text-anchor": "middle", "letter-spacing": 0.8 });
  const counts = `${l.tableCount} tables${l.rows !== null ? ` · ${l.rows.toLocaleString("en-US")} rows` : ""}`;
  const inline = tagW + 8 + textWidth(counts, 11, true) <= hw - 32;
  out += text(inline ? x0 + tagW + 8 : x0, inline ? l.y + 49 : l.y + 68, counts, { "font-size": 11, fill: s.muted, "font-family": MONO });
  const sy = inline ? l.y + 70 : l.y + 86;
  out += text(x0, sy, fitText(l.lane.storage, hw - 32, 10.5, true), { "font-size": 10.5, fill: s.muted, "font-family": MONO });
  if (l.h >= 210) wrapText(l.lane.meaning, hw - 32, 11.5, 3).forEach((ln, i) => { out += text(x0, sy + 20 + i * 15, ln, { "font-size": 11.5, fill: s.muted }); });
  // product pills from the bottom up, wrapping inside the head strip
  const pills = l.lane.products.map((k) => productPill(k, 0, 0, o, s).w);
  const rows: string[][] = [[]];
  let used = 0;
  l.lane.products.forEach((k, i) => {
    if (used && used + pills[i] > hw - 32) { rows.push([]); used = 0; }
    rows[rows.length - 1].push(k);
    used += pills[i] + 5;
  });
  rows.forEach((row, ri) => {
    let bx = x0;
    const by = l.y + l.h - 12 - 20 - (rows.length - 1 - ri) * 24;
    for (const k of row) { const pill = productPill(k, bx, by, o, s); out += pill.svg; bx += pill.w + 5; }
  });
  return out;
}

function cellSvg(c: CellBox, o: ExportOptions): string {
  const f = FRAME.domain(!!o.dark);
  return el("rect", { x: c.x, y: c.y + 7, width: 8, height: 8, rx: 2.5, fill: f.accent })
    + text(c.x + 14, c.y + 15, fitText(c.domain.name.toUpperCase(), Math.max(120, c.w) - 14, 11, false, true), { "font-size": 11, "font-weight": 700, fill: f.text, "letter-spacing": 1.1 });
}

function panelSvg(pn: PanelBox, o: ExportOptions, s: Surface): string {
  const f = FRAME.external(!!o.dark);
  let out = el("rect", { x: pn.x, y: pn.y, width: pn.w, height: pn.h, rx: 16, fill: f.fill, stroke: f.stroke, "stroke-width": 2 });
  out += el("circle", { cx: pn.x + 21, cy: pn.y + 21.5, r: 5, fill: f.text });
  out += text(pn.x + 33, pn.y + 26, pn.title, { "font-size": 13.5, "font-weight": 700, fill: f.text });
  wrapText(pn.subtitle, pn.w - 44, 11.5, 2).forEach((ln, i) => { out += text(pn.x + 33, pn.y + 43 + i * 14, ln, { "font-size": 11.5, fill: s.muted }); });
  return out;
}

function systemMark(logoName: string | null, mono: string, x: number, y: number, size: number, o: ExportOptions): string {
  if (logoName && o.logos?.[logoName]) return logo(logoName, x + 3, y + 3, size - 6, o);
  const f = FRAME.external(!!o.dark);
  return el("circle", { cx: x + size / 2, cy: y + size / 2, r: size / 2, fill: f.fill, stroke: f.stroke })
    + text(x + size / 2, y + size / 2 + 3.6, mono, { "font-size": 10, "font-weight": 700, fill: f.text, "text-anchor": "middle" });
}

function externalSvg(e: ExternalBox, o: ExportOptions, s: Surface): string {
  const f = FRAME.external(!!o.dark);
  return el("rect", { x: e.x, y: e.y, width: e.w, height: e.h, rx: 12, fill: s.card, stroke: s.border })
    + el("rect", { x: e.x, y: e.y + 6, width: 3, height: e.h - 12, rx: 1.5, fill: f.text })
    + systemMark(e.node.logo, e.node.mono, e.x + 10, e.y + (e.h - 26) / 2, 26, o)
    + text(e.x + 44, e.y + e.h / 2 - 2, fitText(e.node.label, e.w - 52, 12.5, false, true), { "font-size": 12.5, "font-weight": 600, fill: s.fg })
    + text(e.x + 44, e.y + e.h / 2 + 13, fitText(e.node.sub, e.w - 52, 10.5), { "font-size": 10.5, fill: s.muted });
}

function archSvg(b: ArchBox, model: ErModel, o: ExportOptions, s: Surface, clipId: string): string {
  const n = b.node;
  if (n.zone === "outside") {
    const f = FRAME.external(!!o.dark);
    const wb = n.facts.find((x) => x.label === "Write-back")?.value;
    let out = el("rect", { x: b.x, y: b.y, width: b.w, height: b.h, rx: 12, fill: s.card, stroke: s.border });
    out += el("rect", { x: b.x, y: b.y + 6, width: 4, height: b.h - 12, rx: 2, fill: f.text });
    out += systemMark(n.logo, n.mono, b.x + 14, b.y + (b.h - 34) / 2, 34, o);
    out += text(b.x + 58, b.y + b.h / 2 - 9, fitText(n.label, b.w - 66, 15, false, true), { "font-size": 15, "font-weight": 700, fill: s.fg });
    out += text(b.x + 58, b.y + b.h / 2 + 7, fitText(n.sub, b.w - 66, 12), { "font-size": 12, fill: s.muted });
    if (wb) {
      const t = `write-back: ${wb.toLowerCase()}`;
      const w = textWidth(t, 10, false, true) + 10;
      out += el("rect", { x: b.x + 58, y: b.y + b.h / 2 + 14, width: Math.min(w, b.w - 66), height: 15, rx: 3, fill: s.soft });
      out += text(b.x + 63, b.y + b.h / 2 + 25, fitText(t, b.w - 76, 10, false, true), { "font-size": 10, "font-weight": 600, fill: s.muted });
    }
    return el("g", {}, out);
  }
  const lane = n.lane ? model.lanes.find((l) => l.id === n.lane) : undefined;
  const accent = lane ? lanePaint(lane.hue, lane.sat, !!o.dark).accent : FRAME.domain(!!o.dark).accent;
  let out = el("rect", { x: b.x, y: b.y, width: b.w, height: b.h, rx: 16, fill: s.card, stroke: s.border });
  out += el("rect", { x: b.x, y: b.y, width: b.w, height: 6, fill: accent, "clip-path": `url(#${clipId})` });
  let lx = b.x + 18;
  for (const k of n.products.slice(0, 2)) { out += logo(k, lx, b.y + 18, 15, o); lx += 23; }
  out += text(lx + 2, b.y + 31, fitText(n.label, b.x + b.w - lx - 16, 16.5, false, true), { "font-size": 16.5, "font-weight": 700, fill: s.fg });
  if (n.sub) out += text(b.x + 18, b.y + 50, fitText(n.sub, b.w - 36, 11, true), { "font-size": 11, fill: s.muted, "font-family": MONO });
  wrapText(n.summary, b.w - 36, 12.5, 3).forEach((ln, i) => { out += text(b.x + 18, b.y + 69 + i * 16, ln, { "font-size": 12.5, fill: s.muted }); });
  if (n.tables !== null) out += text(b.x + 18, b.y + b.h - 12, `${n.tables} tables${n.rows !== null ? ` · ${n.rows.toLocaleString("en-US")} rows` : ""}`, { "font-size": 10.5, fill: s.muted, "font-family": MONO });
  return el("g", {}, out);
}

function domainSvg(d: DomainBox, o: ExportOptions, s: Surface, clipId: string): string {
  const f = FRAME.domain(!!o.dark);
  const tall = d.rowTo > d.rowFrom;
  let out = el("rect", { x: d.x, y: d.y, width: d.w, height: d.h, rx: 16, fill: s.card, stroke: s.border });
  out += el("rect", { x: d.x, y: d.y, width: d.w, height: 6, fill: f.accent, "clip-path": `url(#${clipId})` });
  const x0 = d.x + 16;
  let lx = d.x + d.w - 14;
  for (const k of [...d.products].reverse()) { lx -= 15; out += logo(k, lx, d.y + 16, 13, o); lx -= 6; }
  const title = wrapText(d.domain.name, lx - x0 - 6, 16, 2, true);
  title.forEach((ln, i) => { out += text(x0, d.y + 30 + i * 19, ln, { "font-size": 16, "font-weight": 700, fill: s.fg }); });
  let y = d.y + 30 + (title.length - 1) * 19 + 19;
  wrapText(d.domain.summary, d.w - 32, 12.5, tall ? 4 : 2).forEach((ln) => { out += text(x0, y, ln, { "font-size": 12.5, fill: s.muted }); y += 16; });
  y += 4;
  for (const seg of d.segments) {
    const p = lanePaint(seg.lane.hue, seg.lane.sat, !!o.dark);
    const chip = `${seg.lane.title} · ${seg.tables.length}`;
    const cw = textWidth(chip, 12, false, true) + 10;
    out += el("rect", { x: x0, y: y - 12, width: cw, height: 16, rx: 3, fill: p.bg, stroke: p.border });
    out += text(x0 + 5, y, chip, { "font-size": 12, "font-weight": 600, fill: p.title });
    const names = seg.tables.map((t) => t.label).join(" · ");
    const first = d.w - 32 - cw - 6;
    const lines = wrapText(names, first, 12, tall ? 3 : 1);
    lines.forEach((ln, i) => { out += text(x0 + (i === 0 ? cw + 6 : 0), y + i * 15, i === 0 ? ln : fitText(ln, d.w - 32, 12), { "font-size": 12, fill: s.fg }); });
    y += lines.length * 15 + 6;
  }
  out += text(x0, d.y + d.h - 12, `${d.tables.length} tables${d.rows !== null ? ` · ${d.rows.toLocaleString("en-US")} rows` : ""}`, { "font-size": 10.5, fill: s.muted, "font-family": MONO });
  return el("g", {}, out);
}

function tableSvg(t: TableBox, fk: Map<string, string[]>, o: ExportOptions, s: Surface, clipId: string): string {
  const p = lanePaint(t.lane.hue, t.lane.sat, !!o.dark);
  const tb = t.table;
  const lg = tb.store === "lakebase" ? "lakebase" : "unity-catalog";
  if (t.detail === "entity") {
    let out = el("rect", { x: t.x, y: t.y, width: t.w, height: t.h, rx: 12, fill: s.card, stroke: s.border });
    out += el("rect", { x: t.x, y: t.y, width: 5, height: t.h, fill: p.accent, "clip-path": `url(#${clipId})` });
    out += text(t.x + 16, t.y + 21, fitText(tb.label, t.w - 50, 13, false, true), { "font-size": 13, "font-weight": 600, fill: s.fg });
    out += logo(lg, t.x + t.w - 24, t.y + 10, 11, o);
    out += text(t.x + 16, t.y + 37, fitText(tb.name, t.w - 28, 10.5, true), { "font-size": 10.5, fill: s.muted, "font-family": MONO });
    out += text(t.x + 16, t.y + 54, fitText(tb.comment, t.w - 28, 10.5), { "font-size": 10.5, fill: s.muted });
    return el("g", {}, out);
  }
  const D = DIMS.column;
  let out = el("rect", { x: t.x, y: t.y, width: t.w, height: t.h, rx: 12, fill: s.card, stroke: s.border });
  out += el("rect", { x: t.x, y: t.y, width: t.w, height: D.headerH, fill: p.header, "clip-path": `url(#${clipId})` });
  out += text(t.x + 10, t.y + 17, fitText(tb.name, t.w - 40, 12.5, true, true), { "font-size": 12.5, "font-weight": 600, fill: "#ffffff", "font-family": MONO });
  out += el("rect", { x: t.x + 10, y: t.y + 23, width: 18, height: 13, rx: 3, fill: "rgba(255,255,255,0.25)" });
  out += text(t.x + 19, t.y + 33, "PK", { "font-size": 9, "font-weight": 700, fill: "#ffffff", "text-anchor": "middle" });
  out += text(t.x + 33, t.y + 33.5, fitText(tb.primaryKey.join(", ") || "—", t.w - 120, 10, true), { "font-size": 10, fill: "rgba(255,255,255,0.9)", "font-family": MONO });
  if (tb.rowCount !== null) out += text(t.x + t.w - 10, t.y + 33.5, `${tb.rowCount.toLocaleString("en-US")} rows`, { "font-size": 10, fill: "rgba(255,255,255,0.85)", "text-anchor": "end", "font-family": MONO });
  out += logo(lg, t.x + t.w - 22, t.y + 6, 12, o);
  tb.columns.forEach((c, i) => {
    const y = t.y + D.headerH + i * D.rowH;
    const isFk = fk.has(`${tb.id}.${c.name}`);
    if (i > 0) out += el("line", { x1: t.x + 1, x2: t.x + t.w - 1, y1: y, y2: y, stroke: s.border, "stroke-opacity": 0.6 });
    if (c.pk) out += el("circle", { cx: t.x + 14, cy: y + D.rowH / 2, r: 3.2, fill: "hsl(36 92% 42%)" });
    else if (isFk) out += el("circle", { cx: t.x + 14, cy: y + D.rowH / 2, r: 3, fill: "none", stroke: p.accent, "stroke-width": 1.6 });
    const type = shortType(c.type);
    const typeRight = t.x + t.w - 10;
    out += text(t.x + 24, y + 13.2, fitText(c.name, typeRight - textWidth(type, 10, true) - (t.x + 24) - 8, 11.5, true),
      { "font-size": 11.5, fill: s.fg, "font-family": MONO, "font-weight": c.pk ? 600 : 400 });
    out += text(typeRight, y + 13, type, { "font-size": 10, fill: s.muted, "text-anchor": "end", "font-family": MONO });
  });
  return el("g", {}, out);
}

function edgeStroke(kind: string, hue: number, sat: number, dark: boolean): string {
  if (kind === "external") return FRAME.external(dark).link;
  if (kind === "domain") return dark ? "hsl(214 60% 66%)" : "hsl(229 60% 32%)";
  return lanePaint(hue, sat, dark).edge;
}

function edgesSvg(L: ErLayout, o: ExportOptions): string {
  let out = "";
  L.edges.forEach((e, i) => {
    const stroke = edgeStroke(e.kind, e.hue, e.sat, !!o.dark);
    const big = e.kind === "domain" || e.kind === "arch";
    let g = el("path", { d: e.d, fill: "none", stroke, "stroke-width": big ? 2 : 1.5, "stroke-dasharray": e.dashed ? "2 5" : undefined, "stroke-linecap": "round" });
    for (const m of e.markers) g += el("path", { d: m.d, fill: m.fill ? stroke : "none", stroke, "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round" });
    const rad = big ? 3.6 : 2.8;
    if (o.animated) {
      const dur = Math.max(2.4, Math.min(7, e.length / 110));
      g += el("circle", { r: rad, fill: stroke }, el("animateMotion", { dur: `${dur.toFixed(2)}s`, repeatCount: "indefinite", path: e.d, begin: `-${((i * 0.61) % dur).toFixed(2)}s` }));
    } else g += el("circle", { cx: e.mid.x, cy: e.mid.y, r: rad, fill: stroke });
    out += el("g", { opacity: e.kind === "external" ? 0.75 : e.kind === "fk" ? 0.8 : 0.9 }, g);
  });
  return out;
}

function labelsSvg(L: ErLayout, o: ExportOptions, s: Surface): string {
  let out = "";
  for (const e of L.edges) {
    const stroke = edgeStroke(e.kind, e.hue, e.sat, !!o.dark);
    if (!e.label || !e.showLabel) {
      if (L.level === "domain" && e.count > 1) {
        out += el("g", { transform: `translate(${r(e.labelAt.x)},${r(e.labelAt.y)})` }, el("circle", { r: 9, fill: s.card, stroke, "stroke-opacity": 0.6 })
          + text(0, 3.6, String(e.count), { "font-size": 10, "font-weight": 700, fill: s.fg, "text-anchor": "middle" }));
      }
      continue;
    }
    const { lines, w, h, font } = labelBox(e.label, L.level);
    let g = el("rect", { x: -w / 2, y: -h / 2, width: w, height: h, rx: Math.min(9, h / 2), fill: s.card, stroke, "stroke-opacity": 0.45 });
    lines.forEach((ln, i) => { g += text(0, -h / 2 + 3 + font + i * (font + 2), ln, { "font-size": font, "font-weight": 600, fill: s.fg, "text-anchor": "middle" }); });
    out += el("g", { transform: `translate(${r(e.labelAt.x)},${r(e.labelAt.y)})` }, g);
  }
  return out;
}

function legendSvg(x: number, y: number, w: number, L: ErLayout, model: ErModel, o: ExportOptions, s: Surface): string {
  let out = el("rect", { x, y, width: w, height: LEGEND_H - 18, rx: 14, fill: s.card, stroke: s.border });
  let lx = x + 18;
  for (const l of model.lanes.filter((ln) => model.tables.some((t) => t.lane === ln.id))) {
    out += el("rect", { x: lx, y: y + 16, width: 13, height: 13, rx: 4, fill: lanePaint(l.hue, l.sat, !!o.dark).accent });
    out += text(lx + 19, y + 27, l.title, { "font-size": 11.5, fill: s.fg });
    lx += 19 + textWidth(l.title, 11.5) + 20;
  }
  let px = x + 18;
  for (const k of LEGEND_PRODUCTS) {
    const label = PRODUCTS[k].label;
    out += logo(k, px, y + 42, 13, o);
    out += text(px + 20, y + 53, label, { "font-size": 11.5, fill: s.muted });
    px += 20 + textWidth(label, 11.5) + 20;
  }
  const lineTxt = L.level === "architecture" ? "data / control flow" : L.level === "domain" ? "records point at another domain (keys)" : "logical FK (many → one), documented not enforced";
  const ix = Math.max(lx + 20, x + w - 560);
  const c = edgeStroke("fk", 229, 55, !!o.dark);
  out += el("path", { d: `M${ix},${y + 22} L${ix + 40},${y + 22}`, stroke: c, "stroke-width": 1.6 });
  out += L.level === "architecture" ? el("path", { d: `M${ix + 40},${y + 22} L${ix + 31},${y + 17.5} L${ix + 31},${y + 26.5} Z`, fill: c })
    : el("path", { d: `M${ix + 12},${y + 22} L${ix},${y + 16.5} M${ix + 12},${y + 22} L${ix},${y + 27.5} M${ix + 32},${y + 16.5} L${ix + 32},${y + 27.5}`, stroke: c, "stroke-width": 1.6, fill: "none" });
  out += text(ix + 48, y + 26, lineTxt, { "font-size": 11.5, fill: s.muted });
  const dx = ix + 48 + textWidth(lineTxt, 11.5) + 20;
  out += el("path", { d: `M${dx},${y + 22} L${dx + 40},${y + 22}`, stroke: FRAME.external(!!o.dark).link, "stroke-width": 1.6, "stroke-dasharray": "2 5", "stroke-linecap": "round" });
  out += text(dx + 48, y + 26, "read-only link from a platform source", { "font-size": 11.5, fill: s.muted });
  out += text(x + w - 18, y + 53, model.footnote, { "font-size": 11, fill: s.muted, "text-anchor": "end" });
  return out;
}

/** The current level as one standalone SVG document. */
export function renderErSvg(L: ErLayout, model: ErModel, opts: ExportOptions = {}): string {
  const o: ExportOptions = { ...opts, used: new Set<string>() };
  const s = surfaces(!!o.dark);
  const legend = o.legend !== false;
  const W = Math.max(L.width, 900) + MARGIN * 2;
  const H = L.height + MARGIN * 2 + TITLE_H + (legend ? LEGEND_H : 0);
  const fk = fkTargetsOf(relationsOf(model));
  const defs: string[] = [];
  const clip = (id: string, x: number, y: number, w: number, h: number, rx: number) => { defs.push(el("clipPath", { id }, el("rect", { x, y, width: w, height: h, rx }))); return id; };

  let body = boundarySvg(L, o, s);
  if (L.panel) body += panelSvg(L.panel, o, s);
  for (const l of L.lanes) body += laneSvg(l, o, s);
  body += edgesSvg(L, o);
  for (const c of L.cells) body += cellSvg(c, o);
  L.arch.forEach((b, i) => { body += archSvg(b, model, o, s, clip(`c-a${i}`, b.x, b.y, b.w, b.h, 16)); });
  L.domains.forEach((d, i) => { body += domainSvg(d, o, s, clip(`c-d${i}`, d.x, d.y, d.w, d.h, 16)); });
  L.tables.forEach((t, i) => { body += tableSvg(t, fk, o, s, clip(`c-t${i}`, t.x, t.y, t.w, t.h, 12)); });
  for (const e of L.externals) body += externalSvg(e, o, s);
  body += labelsSvg(L, o, s);

  const meta = LEVEL_META[L.level];
  const title = o.title ?? `${model.title} · ${meta.label}`;
  const subtitle = o.subtitle ?? `${model.tables.length} tables · ${model.domains.length} domains · ${model.relationships.length} relationships · ${meta.hint.split(".")[0]}`;
  const head = text(MARGIN, MARGIN + 26, title, { "font-size": 24, "font-weight": 800, fill: s.fg, "letter-spacing": -0.4 })
    + text(MARGIN, MARGIN + 50, subtitle, { "font-size": 13, fill: s.muted });
  const foot = legend ? legendSvg(MARGIN, MARGIN + TITLE_H + L.height + 18, W - MARGIN * 2, L, model, o, s) : "";
  for (const name of o.used!) {
    defs.push(el("symbol", { id: `lg-${name}`, viewBox: "0 0 100 100" },
      el("image", { href: o.logos![name], "xlink:href": o.logos![name], x: 0, y: 0, width: 100, height: 100, preserveAspectRatio: "xMidYMid meet" })));
  }
  return `<?xml version="1.0" encoding="UTF-8"?>\n` + el("svg", {
    xmlns: "http://www.w3.org/2000/svg", "xmlns:xlink": "http://www.w3.org/1999/xlink", width: W, height: H, viewBox: `0 0 ${r(W)} ${r(H)}`,
    role: "img", "aria-label": title,
  }, el("defs", {}, defs.join("")) + el("rect", { x: 0, y: 0, width: W, height: H, fill: s.bg }) + head
    + el("g", { transform: `translate(${MARGIN},${MARGIN + TITLE_H})` }, body) + foot);
}

/** Every logo name the export of this layout needs. */
export function logosUsed(L: ErLayout): string[] {
  const names = new Set<string>(["databricks", "unity-catalog", "lakebase", ...LEGEND_PRODUCTS]);
  for (const l of L.lanes) l.lane.products.forEach((p) => names.add(p));
  for (const b of L.arch) { b.node.products.forEach((p) => names.add(p)); if (b.node.logo) names.add(b.node.logo); }
  for (const d of L.domains) d.products.forEach((p) => names.add(p));
  for (const x of L.externals) if (x.node.logo) names.add(x.node.logo);
  return [...names].filter((n) => n in LOGO_URL);
}

export async function loadLogoDataUris(names: string[], fetcher: typeof fetch = fetch): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  await Promise.all(names.map(async (n) => {
    const url = LOGO_URL[n];
    if (!url) return;
    try {
      if (url.startsWith("data:")) { out[n] = url; return; }
      const res = await fetcher(url);
      if (!res.ok) return;
      const blob = await res.blob();
      out[n] = await new Promise<string>((resolve, reject) => {
        const fr = new FileReader();
        fr.onload = () => resolve(String(fr.result));
        fr.onerror = () => reject(fr.error);
        fr.readAsDataURL(blob);
      });
    } catch { /* a missing logo draws a monogram */ }
  }));
  return out;
}

/** Browsers cap canvas size (Chrome ≈ 268 M px, Safari ≈ 16.7 M px, 16 384 px a side in several engines): try the
 * full 2× first, then the Safari-safe area, then smaller, until the raster fits and encodes. */
const MAX_SIDE = 16384;
const SAFE_AREA = 16_700_000;

/** Rasterise an SVG document to PNG at `scale` × its viewBox size (2 = retina / slides). */
export async function svgToPngBlob(svg: string, scale = 2): Promise<Blob> {
  const m = /viewBox="0 0 ([\d.]+) ([\d.]+)"/.exec(svg);
  const vw = m ? Number(m[1]) : 1200, vh = m ? Number(m[2]) : 800;
  const img = new Image();
  img.decoding = "async";
  const loaded = new Promise<void>((resolve, reject) => { img.onload = () => resolve(); img.onerror = () => reject(new Error("The SVG could not be rasterised")); });
  img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
  await loaded;
  const full = Math.min(scale, MAX_SIDE / vw, MAX_SIDE / vh);
  const safe = Math.min(full, Math.sqrt(SAFE_AREA / (vw * vh)));
  const scales = [...new Set([full, safe, safe * 0.6, safe * 0.36].map((k) => Math.round(k * 1000) / 1000))].filter((k) => k > 0);
  let lastError = "PNG encoding failed (the diagram is too large for this browser's canvas)";
  for (const k of scales) {
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(vw * k));
    canvas.height = Math.max(1, Math.round(vh * k));
    const ctx = canvas.getContext("2d");
    if (!ctx) { lastError = "Canvas 2D is not available in this browser"; continue; }
    try {
      ctx.imageSmoothingQuality = "high";
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    } catch (e) {
      lastError = e instanceof Error ? e.message : String(e);
      continue;
    }
    const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob((b) => resolve(b), "image/png"));
    if (blob) return blob;
  }
  throw new Error(lastError);
}

export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

/** Render + download the current level; returns what was produced (handy for tests and callers). */
export async function exportLevel(kind: "svg" | "png", L: ErLayout, model: ErModel, opts: { prefix: string; dark?: boolean }): Promise<{ filename: string; blob: Blob; svg: string }> {
  const logos = await loadLogoDataUris(logosUsed(L));
  const svg = renderErSvg(L, model, { dark: opts.dark, animated: kind === "svg", logos });
  const filename = `${opts.prefix}-${LEVEL_META[L.level].file}.${kind}`;
  const blob = kind === "svg" ? new Blob([svg], { type: "image/svg+xml" }) : await svgToPngBlob(svg, 2);
  downloadBlob(blob, filename);
  return { filename, blob, svg };
}
