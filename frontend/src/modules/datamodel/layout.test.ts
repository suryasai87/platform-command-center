import { describe, expect, it } from "vitest";
import fixture from "./__fixtures__/data-model.json";
import { toErModel } from "./adapter";
import { DIMS, clearPoint, curve, endMarker, focusOf, gridOf, layoutEr, type Rect } from "./layout";
import { LEVELS } from "./types";

const model = toErModel(fixture);
const inside = (a: Rect, b: Rect) => a.x >= b.x - 0.5 && a.y >= b.y - 0.5 && a.x + a.w <= b.x + b.w + 0.5 && a.y + a.h <= b.y + b.h + 0.5;
const overlap = (a: Rect, b: Rect) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
const pairs = <T,>(xs: T[]) => xs.flatMap((a, i) => xs.slice(i + 1).map((b) => [a, b] as const));

describe("deterministic layout", () => {
  it("the same model always produces the identical drawing at every level (no randomness, no measuring)", () => {
    for (const level of LEVELS) {
      const a = JSON.stringify(layoutEr(model, level));
      const b = JSON.stringify(layoutEr(toErModel(JSON.parse(JSON.stringify(fixture))), level));
      expect(a, level).toBe(b);
    }
    const arch = layoutEr(model, "architecture");
    const A = DIMS.arch;
    const x0 = A.extW + A.toBoundary + DIMS.boundaryPad + 8, y0 = DIMS.boundaryHeadH + 10;
    const at = (id: string) => arch.arch.find((b) => b.node.id === id)!;
    expect([at("collector").x, at("collector").y]).toEqual([x0, y0]);
    expect([at("gold").x, at("gold").y]).toEqual([x0 + (A.nodeW + A.gapX), y0]);
    expect(at("system_tables").x).toBe(0);
  });

  it("shares one lanes × domain-columns grid: domains span exactly the lanes they hold tables in, columns never collide", () => {
    const g = gridOf(model);
    expect(g.lanes.map((l) => l.id)).toEqual(["gold", "serving", "app", "sandbox"]);
    expect(g.spans.get("identity")).toEqual([0, 1]);
    expect(g.spans.get("risk")).toEqual([0, 2]);
    expect(g.spans.get("remediation")).toEqual([2, 2]);
    expect(g.spans.get("sandbox")).toEqual([3, 3]);
    for (const [a, b] of pairs([...g.colOf.keys()])) {
      if (g.colOf.get(a) !== g.colOf.get(b)) continue;
      const [a0, a1] = g.spans.get(a)!, [b0, b1] = g.spans.get(b)!;
      expect(a0 <= b1 && b0 <= a1, `${a} and ${b} share a column`).toBe(false);
    }
  });
});

describe("Domains / Entities / Columns", () => {
  it("domain boxes: one per domain, inside the boundary, never overlapping; sources sit outside", () => {
    const L = layoutEr(model, "domain");
    expect(L.domains.map((d) => d.domain.id)).toEqual(model.domains.map((d) => d.id));
    for (const d of L.domains) expect(inside(d, L.boundary), d.domain.id).toBe(true);
    for (const [a, b] of pairs(L.domains)) expect(overlap(a, b), `${a.domain.id} vs ${b.domain.id}`).toBe(false);
    expect(L.externals.map((x) => x.node.id)).toEqual(["system_tables", "uc_information_schema", "scim_permissions"]);
    for (const x of L.externals) expect(overlap(x, L.boundary), x.node.id).toBe(false);
    expect(L.panel?.subtitle).toBe("Outside the app boundary · read-only link");
  });

  it("entities sit in their lane band and their domain's grid column; every declared FK is drawn", () => {
    const D = layoutEr(model, "domain");
    for (const level of ["entity", "column"] as const) {
      const L = layoutEr(model, level);
      expect(L.tables).toHaveLength(94);
      for (const t of L.tables) {
        const lane = L.lanes.find((l) => l.lane.id === t.table.lane)!;
        expect(inside(t, lane), `${level} ${t.table.id}`).toBe(true);
        expect(t.col).toBe(D.domains.find((d) => d.domain.id === t.table.domain)!.col);
      }
      for (const [a, b] of pairs(L.tables)) expect(overlap(a, b), `${level} ${a.table.id} vs ${b.table.id}`).toBe(false);
      const fk = L.edges.filter((e) => e.kind === "fk");
      expect(fk).toHaveLength(model.relationships.length);
      expect(fk.every((e) => e.markers.length === 2 && e.d.startsWith("M"))).toBe(true);
      expect(L.edges.filter((e) => e.kind === "external").every((e) => e.dashed)).toBe(true);
    }
    const C = layoutEr(model, "column");
    const p = C.tables.find((t) => t.table.id === "platform_cc.principals")!;
    expect(p.h).toBe(42 + p.table.columns.length * 19 + 8);
  });

  it("architecture: platform sources outside the boundary, components inside on their grid, arrowed flows", () => {
    const L = layoutEr(model, "architecture");
    const out = L.arch.filter((b) => b.node.zone === "outside");
    const inn = L.arch.filter((b) => b.node.zone === "inside");
    expect(out.map((b) => b.node.id)).toEqual(["system_tables", "uc_information_schema", "scim_permissions"]);
    for (const b of out) expect(b.x + b.w).toBeLessThan(L.boundary.x);
    for (const b of inn) expect(inside(b, L.boundary), b.node.id).toBe(true);
    for (const [a, b] of pairs(L.arch)) expect(overlap(a, b), `${a.node.id} vs ${b.node.id}`).toBe(false);
    const byId = new Map(L.arch.map((b) => [b.node.id, b]));
    expect(byId.get("gold")!.x).toBeGreaterThan(byId.get("collector")!.x);
    expect(byId.get("serving")!.x).toBeGreaterThan(byId.get("gold")!.x);
    expect(L.edges).toHaveLength(model.architecture.edges.length);
    expect(L.edges.every((e) => e.markers.length === 1 && e.markers[0].fill && e.showLabel)).toBe(true);
  });

  it("a partial payload (derived architecture and domains) still lays out every level", () => {
    const m = toErModel({ tables: [
      { table: "platform_cc.principals", columns: [{ name: "principal_key", type: "STRING" }] },
      { name: "alert", schema: "pcc", store: "lakebase", columns: [{ name: "alert_id", type: "text" }] },
    ] });
    for (const level of LEVELS) {
      const L = layoutEr(m, level);
      expect(L.width, level).toBeGreaterThan(0);
      expect(L.height, level).toBeGreaterThan(0);
    }
    expect(layoutEr(m, "architecture").arch.length).toBeGreaterThanOrEqual(5);
  });
});

describe("focus", () => {
  it("zoom targets: a lane's domains, a domain's entities, a table with room around it", () => {
    const D = layoutEr(model, "domain");
    const lane = focusOf(D, { lane: "app" });
    expect(lane.keys!.has("l:app") && lane.keys!.has("d:remediation") && !lane.keys!.has("d:identity")).toBe(true);
    expect(lane.rect).not.toBeNull();
    const E = layoutEr(model, "entity");
    const dom = focusOf(E, { domain: "remediation" });
    const rem = E.tables.filter((t) => t.table.domain === "remediation");
    expect(rem).toHaveLength(5);
    for (const t of rem) { expect(dom.keys!.has(t.key)).toBe(true); expect(inside(t, dom.rect!)).toBe(true); }
    const C = layoutEr(model, "column");
    const t = focusOf(C, { domain: "remediation", table: "pcc.approval" });
    expect(inside(C.tables.find((x) => x.table.id === "pcc.approval")!, t.rect!)).toBe(true);
    expect(t.keys!.has("t:pcc.remediation_request")).toBe(true); // its neighbours stay bright
    expect(focusOf(C, {})).toEqual({ keys: null, rect: null });
  });
});

describe("geometry", () => {
  it("curves leave and enter perpendicular; markers tell one from many; labels avoid boxes", () => {
    const c = curve({ x: 0, y: 0 }, "r", { x: 200, y: 100 }, "l");
    expect(c.p[1].y).toBe(0);
    expect(c.p[1].x).toBeGreaterThan(0);
    expect(c.p[2].x).toBeLessThan(200);
    expect(c.at(0)).toEqual({ x: 0, y: 0 });
    expect(endMarker({ x: 0, y: 0 }, "r", true).d.match(/M/g)).toHaveLength(3);
    expect(endMarker({ x: 0, y: 0 }, "r", false).d.match(/M/g)).toHaveLength(1);
    const mid = c.at(0.5);
    const p = clearPoint(c, [{ x: mid.x - 20, y: mid.y - 20, w: 40, h: 40 }]);
    expect(Math.hypot(p.x - mid.x, p.y - mid.y)).toBeGreaterThan(20);
  });
});
