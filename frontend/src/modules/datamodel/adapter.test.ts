import { describe, expect, it } from "vitest";
import fixture from "./__fixtures__/data-model.json";
import { humanize, inferPrimaryKey, laneOf, parseEnd, toErModel } from "./adapter";

/** The payload without the additive ER fields (what an older backend, or one mid-build, returns). */
function bare(): unknown {
  const d = JSON.parse(JSON.stringify(fixture)) as Record<string, unknown>;
  delete d.domains;
  delete d.relationships;
  delete d.architecture;
  const strip = (t: Record<string, unknown>) => { delete t.domain; delete t.primary_key_source; delete t.primary_key; };
  for (const s of d.schemas as { tables: Record<string, unknown>[] }[]) s.tables.forEach(strip);
  for (const s of (d.lakebase as { schemas: { tables: Record<string, unknown>[] }[] }).schemas) s.tables.forEach(strip);
  return d;
}

/** A partial payload: a handful of flat tables, no lanes / domains / relationships / architecture / keys. */
const PARTIAL = {
  tables: [
    { table: "platform_cc.principals", columns: [{ name: "principal_key", type: "STRING" }, { name: "name", type: "STRING" }] },
    { table: "platform_cc.uc_grants", row_count: 375000, columns: [{ name: "grant_key", type: "STRING" }, { name: "principal_key", type: "STRING" }, { name: "privilege", type: "STRING" }] },
    { name: "risk_findings", schema: "pcc_serving", store: "lakebase", columns: [{ name: "finding_id", type: "text" }, { name: "principal_key", type: "text" }] },
    { name: "alert", schema: "pcc", store: "lakebase", columns: [{ name: "alert_id", type: "text" }, { name: "request_id", type: "text" }] },
    { name: "remediation_request", schema: "pcc", store: "lakebase", columns: [{ name: "request_id", type: "text" }, { name: "status", type: "text" }] },
    { name: "mystery_table", schema: "pcc", store: "lakebase", columns: [{ name: "note", type: "text" }] },
  ],
};

describe("toErModel — full payload", () => {
  const m = toErModel(fixture);

  it("reads gold, serving, app-store and sandbox tables onto their lanes with keys and plain names", () => {
    expect(m.tables).toHaveLength(94);
    expect(m.lanes.map((l) => l.id)).toEqual(["gold", "serving", "app", "sandbox"]);
    const count = (lane: string) => m.tables.filter((t) => t.lane === lane).length;
    expect([count("gold"), count("serving"), count("app"), count("sandbox")]).toEqual([34, 30, 27, 3]);
    const p = m.tables.find((t) => t.id === "platform_cc.principals")!;
    expect(p).toMatchObject({ label: "Principals", store: "uc", domain: "identity", primaryKey: ["principal_key"], pkSource: "declared" });
    expect(p.fullName).toBe("demo_catalog.platform_cc.principals");
    const copy = m.tables.find((t) => t.id === "pcc_serving.uc_grants")!;
    expect(copy).toMatchObject({ lane: "serving", store: "lakebase", label: "UC grants + ownership", domain: "identity" });
    expect(m.tables.find((t) => t.id === "platform_cc.hist_uc_grants")!.label).toBe("UC grants + ownership (history)");
    const req = m.tables.find((t) => t.id === "pcc.remediation_request")!;
    expect(req).toMatchObject({ lane: "app", store: "lakebase", domain: "remediation", primaryKey: ["request_id"] });
    expect(req.columns.find((c) => c.name === "status")!.nullable).toBe(true);
    expect(m.lanes.find((l) => l.id === "gold")!.storage).toBe("demo_catalog.platform_cc");
    expect(m.lanes.find((l) => l.id === "app")!.storage).toBe("Lakebase Postgres · pcc");
  });

  it("takes the declared domains, relationships and architecture as-is (nothing derived)", () => {
    expect(m.derived).toEqual({ domains: false, relationships: false, architecture: false, primaryKeys: false });
    expect(m.domains.map((d) => d.id)).toEqual(["identity", "risk", "cost", "compute", "estate", "config", "alerts", "remediation", "certification", "audit", "sandbox"]);
    const all = m.domains.flatMap((d) => d.tables);
    expect(all).toHaveLength(94);
    expect(new Set(all).size).toBe(94);
    expect(m.relationships).toHaveLength(43);
    expect(m.relationships.find((r) => r.from.columns[0] === "rollback_of")).toMatchObject({ from: { table: "pcc.remediation_request" }, to: { table: "pcc.remediation_request" } });
    const cross = m.relationships.find((r) => r.from.table === "pcc.finding_state" && r.to.table === "pcc_serving.risk_findings")!;
    expect(cross).toMatchObject({ label: "workflow state of", kind: "cross_store" });
    const ids = m.architecture.nodes.map((n) => n.id);
    expect(ids).toEqual(expect.arrayContaining(["system_tables", "uc_information_schema", "scim_permissions", "collector", "gold", "serving", "app", "app_store", "genie"]));
    const sys = m.architecture.nodes.find((n) => n.id === "system_tables")!;
    expect(sys).toMatchObject({ zone: "outside", col: 0, mono: "ST" });
    expect(sys.targets).toContain("platform_cc.cost_daily");
    expect(m.architecture.nodes.find((n) => n.id === "app_store")!.lane).toBe("app");
    expect(m.boundary).toBe("Platform Command Center");
  });
});

describe("toErModel — partial payloads never crash", () => {
  it("bare payload (no domains / relationships / architecture / keys): derives them from the contracts and says so", () => {
    const m = toErModel(bare());
    expect(m.tables).toHaveLength(94);
    expect(m.derived).toEqual({ domains: true, relationships: true, architecture: true, primaryKeys: true });
    // domains come from the contract's rules, not one per lane
    expect(m.domains.map((d) => d.id)).toEqual(["identity", "risk", "cost", "compute", "estate", "config", "alerts", "remediation", "certification", "audit", "sandbox"]);
    expect(m.domains.flatMap((d) => d.tables).sort()).toEqual(m.tables.map((t) => t.id).sort());
    expect(m.tables.find((t) => t.id === "platform_cc.hist_workspace_acls")!.domain).toBe("identity");
    // FKs by key names prefer the owner on the same lane (gold → gold, serving → serving, app → app)
    const fk = (from: string, col: string) => m.relationships.find((r) => r.from.table === from && r.from.columns[0] === col)?.to.table;
    expect(fk("platform_cc.uc_grants", "principal_key")).toBe("platform_cc.principals");
    expect(fk("pcc_serving.uc_grants", "principal_key")).toBe("pcc_serving.principals");
    expect(fk("pcc.approval", "request_id")).toBe("pcc.remediation_request");
    expect(fk("pcc.finding_state", "request_id")).toBe("pcc.remediation_request");
    expect(m.relationships.some((r) => r.to.table.includes(".hist_"))).toBe(false);
    // the contract's architecture: sources outside, collector → gold → serving → app → app store
    expect(m.architecture.nodes.filter((n) => n.zone === "outside").map((n) => n.id)).toEqual(["system_tables", "uc_information_schema", "scim_permissions"]);
    expect(m.architecture.edges.map((e) => `${e.from}>${e.to}`)).toEqual(expect.arrayContaining([
      "collector>gold", "gold>serving", "serving>app", "app>app_store", "app_store>sandbox"]));
    expect(m.architecture.nodes.find((n) => n.id === "scim_permissions")!.facts.find((f) => f.label === "Write-back")!.value).toMatch(/sandbox/);
  });

  it("partial flat payload: lanes, contract domains, inferred keys and derived FKs; unknown tables get a lane domain", () => {
    const m = toErModel(PARTIAL);
    expect(m.tables.map((t) => t.id)).toEqual(["platform_cc.principals", "platform_cc.uc_grants", "pcc_serving.risk_findings", "pcc.alert", "pcc.remediation_request", "pcc.mystery_table"]);
    expect(m.lanes.map((l) => l.id)).toEqual(["gold", "serving", "app"]);
    expect(m.tables.find((t) => t.name === "uc_grants")!.primaryKey).toEqual(["grant_key"]);
    expect(m.tables.find((t) => t.name === "mystery_table")!.primaryKey).toEqual([]);
    expect(m.relationships.map((r) => `${r.from.table}.${r.from.columns} → ${r.to.table}`)).toEqual([
      "platform_cc.uc_grants.principal_key → platform_cc.principals",
      "pcc_serving.risk_findings.principal_key → platform_cc.principals",
      "pcc.alert.request_id → pcc.remediation_request"]);
    expect(m.domains.map((d) => d.id)).toEqual(["identity", "risk", "alerts", "remediation", "lane:app"]);
    expect(m.domains.find((d) => d.id === "lane:app")!.name).toBe("Lakebase app store · other");
    expect(m.architecture.nodes.map((n) => n.id)).toEqual(expect.arrayContaining(["collector", "gold", "serving", "app", "app_store"]));
  });

  it("garbage, envelopes, a declared lane list and bad relationships", () => {
    for (const bad of [null, undefined, "x", 42, [], { schemas: 5 }, { lakebase: "nope" }, { tables: [{ columns: 3 }] }]) {
      const m = toErModel(bad);
      expect(m.tables).toEqual([]);
      expect(m.domains).toEqual([]);
      expect(m.architecture.nodes).toEqual([]);
    }
    expect(toErModel({ data: PARTIAL, source: "synthetic" }).tables).toHaveLength(6);
    const lanes = toErModel({ ...PARTIAL, lanes: [{ id: "app", title: "App state", tag: "pcc" }] });
    expect(lanes.lanes.map((l) => l.id)).toEqual(["app", "gold", "serving"]);
    expect(lanes.lanes[0]).toMatchObject({ title: "App state", tag: "pcc" });
    const r = toErModel({ ...PARTIAL, relationships: [{ from: "pcc.alert.nope", to: "pcc.remediation_request.request_id", label: "x" },
      ["pcc.alert.request_id", "missing.table.id", "y"], { from_table: "alert", from_columns: ["request_id"], to_table: "remediation_request", to_columns: ["request_id"], label: "ok" }] });
    expect(r.relationships.map((x) => x.label)).toEqual(["ok"]);
    expect(r.derived.relationships).toBe(false);
  });
});

describe("toErModel — key shapes the backend uses", () => {
  it("reads column pk flags and the top-level primary_keys map (composite keys included)", () => {
    const m = toErModel({
      schemas: [{ name: "platform_cc", layer: "gold", store: "uc", tables: [
        { name: "principals", table: "platform_cc.principals", columns: [{ name: "principal_key", type: "STRING", pk: true }, { name: "name", type: "STRING", pk: false }] },
        { name: "group_members", table: "platform_cc.group_members", columns: [{ name: "group_key", type: "STRING" }, { name: "member_key", type: "STRING" }, { name: "depth", type: "INT" }] },
      ] }],
      primary_keys: { "platform_cc.group_members": ["group_key", "member_key"] },
      relationships: [],
    });
    expect(m.tables.find((t) => t.name === "principals")).toMatchObject({ primaryKey: ["principal_key"], pkSource: "api" });
    expect(m.tables.find((t) => t.name === "group_members")).toMatchObject({ primaryKey: ["group_key", "member_key"], pkSource: "declared" });
    expect(m.derived.primaryKeys).toBe(false);
  });
});

describe("adapter helpers", () => {
  it("parses ends, infers keys, places lanes and humanizes names", () => {
    expect(parseEnd("pcc.cert_item.(campaign_id, item_id)")).toEqual({ table: "pcc.cert_item", columns: ["campaign_id", "item_id"] });
    expect(parseEnd("platform_cc.principals.principal_key")).toEqual({ table: "platform_cc.principals", columns: ["principal_key"] });
    expect(parseEnd("alert.alert_id", new Set(["pcc.alert"]))).toEqual({ table: "pcc.alert", columns: ["alert_id"] });
    expect(inferPrimaryKey([{ name: "grant_key" }, { name: "privilege" }])).toEqual(["grant_key"]);
    expect(inferPrimaryKey([{ name: "usage_date" }, { name: "workspace_id" }])).toEqual([]);
    expect(laneOf("pcc_serving", "", "lakebase")).toBe("serving");
    expect(laneOf("pcc_dev", "", "lakebase")).toBe("app");
    expect(laneOf("platform_cc_sandbox", "", "uc")).toBe("sandbox");
    expect(laneOf("platform_cc", "", "uc")).toBe("gold");
    expect(laneOf("anything", "", "uc", "serving")).toBe("serving");
    expect(humanize("perm_changes")).toBe("Permission changes (snapshot diffs)");
    expect(humanize("hist_principals")).toBe("Principals (history)");
    expect(humanize("weird_new_table")).toBe("Weird new table");
  });
});
