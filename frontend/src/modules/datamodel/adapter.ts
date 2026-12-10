// Platform Command Center adapter: GET /api/data-model payload → ErModel. Tolerant by design — the full payload
// carries domains, relationships, primary keys and the architecture; an older or partial payload still produces a
// model, with the missing parts derived client-side from contracts/data_contract.md + contracts/app_store.md
// (flagged in `derived` so the UI says so). Never throws.
//
// Table sources it reads (any combination):
//   schemas: [{name, layer?, store?, full_name?, comment?, tables: [table…]}]       nested (UC and/or Lakebase)
//   tables:  [table…] | {"schema.table": table}                                      flat
//   lakebase: {schema, tables} | {schemas: [{name, tables}]} | [schema obj | table]   Lakebase (pcc_serving + pcc)
// table = {name | table ("schema.table"), schema?, full_name?, layer?, lane?, store?, domain?, comment?,
//          row_count? | rows?, primary_key?, primary_key_source?, producer?, columns: [{name, type | data_type,
//          comment?, nullable?, primary_key?}]}
import { DEFAULT_LANES, fallbackLane } from "./config";
import type {
  ErArchEdge, ErArchNode, ErColumn, ErDomain, ErEnd, ErFact, ErLane, ErModel, ErRelationship, ErTable,
} from "./types";

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown, d = ""): string => (typeof v === "string" ? v : typeof v === "number" && Number.isFinite(v) ? String(v) : d);
const num = (v: unknown): number | null => {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v.trim() && Number.isFinite(Number(v))) return Number(v);
  return null;
};

/** Plain-language names where the table name alone reads badly (everything else is humanized). */
export const TABLE_LABELS: Record<string, string> = {
  uc_grants: "UC grants + ownership",
  workspace_acls: "Workspace ACLs",
  group_members: "Group membership (transitive)",
  privileged_identities: "Privileged identities",
  principal_capabilities: "Principal capabilities (SoD input)",
  activity: "Last activity per principal",
  privilege_events: "Privilege events (audit)",
  perm_changes: "Permission changes (snapshot diffs)",
  perm_snapshots: "Permission snapshots",
  unused_grants: "Unused direct grants",
  sensitive_tables: "Sensitive (PII) tables",
  risk_findings: "Risk findings",
  cost_daily: "Daily cost (billed + list)",
  cost_hourly: "Hourly cost (72 h)",
  cost_by_query: "Cost per query (list)",
  job_cost: "Job cost (30 d)",
  cost_anomalies: "Cost anomalies",
  cost_forecast: "Cost forecast (estimate)",
  compute_inventory: "Compute inventory",
  optimization_recs: "Optimisation recommendations",
  provisioning_events: "Provisioning events",
  labor_activity: "Admin effort (labour input)",
  list_prices: "List prices per SKU",
  estate_summary: "Account estate (counts only)",
  collector_runs: "Collector runs",
  sandbox_resources: "Sandbox ownership ledger",
  coverage: "Coverage (what is real)",
  app_role_grant: "App role grants",
  user_seen: "Users seen (role picker)",
  monitored_workspace: "Monitored workspaces",
  policy: "Policies",
  approval_policy: "Approval policy per risk",
  sod_rule: "Segregation-of-duties rules",
  watch_item: "Fast-lane watch list",
  notification_channel: "Notification channels",
  alert: "Alerts",
  alert_event: "Alert events",
  fast_lane_state: "Fast-lane state",
  poller_status: "Poller status (leader)",
  remediation_request: "Remediation requests",
  approval: "Approvals",
  action_token: "One-use action tokens",
  execution_log: "Execution log",
  review_item: "Review items",
  cert_campaign: "Certification campaigns",
  cert_item: "Certification items",
  audit_log: "Audit log (hash-chained)",
  finding_state: "Finding workflow state",
  rec_state: "Recommendation state",
  export_log: "Export log",
  budget: "Budgets",
  cost_mapping: "Cost mappings",
  rate_card: "Labour rate card",
  patients_pii_demo: "Patients PII (synthetic)",
  finance_ledger_demo: "Finance ledger (synthetic)",
  ops_metrics_demo: "Ops metrics (synthetic)",
};

export function humanize(name: string): string {
  const hist = /^hist_/.test(name);
  const base = name.replace(/^hist_/, "");
  if (TABLE_LABELS[base]) return hist ? `${TABLE_LABELS[base]} (history)` : TABLE_LABELS[base];
  const s = base.replace(/_/g, " ").trim();
  const out = s ? s.charAt(0).toUpperCase() + s.slice(1) : name;
  return hist ? `${out} (history)` : out;
}

/**
 * Business domains of contracts/data_contract.md + contracts/app_store.md — the fallback when the payload does not
 * declare domains. A `hist_*` table joins the domain of its current table.
 */
export const DOMAIN_RULES: { id: string; name: string; summary: string; tables: string[] }[] = [
  { id: "identity", name: "Identities & access", summary: "Who exists, which groups they belong to, and every UC grant and workspace ACL they hold — directly, via a group, by ownership or by admin role.",
    tables: ["principals", "group_members", "uc_grants", "workspace_acls", "privileged_identities", "principal_capabilities", "activity"] },
  { id: "risk", name: "Risk & change history", summary: "Rule-based findings, privilege-relevant audit events, snapshot diffs and unused grants — plus the app's workflow state over them.",
    tables: ["risk_findings", "privilege_events", "perm_changes", "perm_snapshots", "unused_grants", "sensitive_tables", "finding_state"] },
  { id: "cost", name: "Spend & budgets", summary: "Billed and list cost by day, hour, query and job; anomalies and the forecast (estimates); budgets, mappings and the labour rate card.",
    tables: ["cost_daily", "cost_hourly", "cost_by_query", "job_cost", "cost_anomalies", "cost_forecast", "list_prices", "budget", "cost_mapping", "rate_card"] },
  { id: "compute", name: "Compute & optimisation", summary: "Inventory, utilisation, provisioning and admin effort, and the savings recommendations (estimates) with their workflow state.",
    tables: ["compute_inventory", "utilization", "optimization_recs", "provisioning_events", "labor_activity", "rec_state"] },
  { id: "estate", name: "Estate & coverage", summary: "Monitored workspaces, the account estate in counts only, collector runs and what telemetry is live, partial or not available.",
    tables: ["workspaces", "estate_summary", "coverage", "collector_runs", "sandbox_resources", "monitored_workspace"] },
  { id: "config", name: "Roles & policy", summary: "In-app roles granted by admins, the users seen, policies, approval rules, SoD rules, the fast-lane watch list and notification channels.",
    tables: ["app_role_grant", "user_seen", "policy", "approval_policy", "sod_rule", "watch_item", "notification_channel"] },
  { id: "alerts", name: "Near-real-time alerts", summary: "Alerts raised by the fast-lane poller, the audit job and cost rules, their events, the poller's leader state and notifications.",
    tables: ["alert", "alert_event", "fast_lane_state", "poller_status", "notification"] },
  { id: "remediation", name: "Remediation workflow", summary: "One request per change: plan, approvals, the one-use signed token, the execution log and post-hoc review items.",
    tables: ["remediation_request", "approval", "action_token", "execution_log", "review_item"] },
  { id: "certification", name: "Access certification", summary: "Campaigns and their keep / revoke / modify decisions; a revoke opens a remediation request.",
    tables: ["cert_campaign", "cert_item"] },
  { id: "audit", name: "Audit evidence", summary: "The tamper-evident, hash-chained audit trail and the log of every export.",
    tables: ["audit_log", "export_log"] },
  { id: "sandbox", name: "Remediation sandbox", summary: "Synthetic tables that the approval-gated executor may change for real.",
    tables: ["patients_pii_demo", "finance_ledger_demo", "ops_metrics_demo"] },
];

const LANE_ORDER = DEFAULT_LANES.map((l) => l.id);

/** Which lane a table sits on: an explicit known lane wins, then the schema / layer / store. */
export function laneOf(schema: string, layer: string, store: "uc" | "lakebase", explicit?: string): string {
  if (explicit && LANE_ORDER.includes(explicit)) return explicit;
  const l = `${layer || ""} ${schema}`.toLowerCase();
  if (l.includes("sandbox")) return "sandbox";
  if (l.includes("serving")) return "serving";
  if (store === "lakebase") return "app";
  if (/(^|\s)(app|app_store|pcc|pcc_dev)(\s|$)/.test(l)) return "app";
  if (l.includes("gold") || l.includes("platform_cc") || l.includes("history")) return "gold";
  return (layer || "gold").toLowerCase();
}

const firstSentence = (s: string) => {
  const m = /^(.+?[.;])(\s|$)/.exec(s.trim());
  return (m ? m[1] : s).trim();
};

/** Leading `*_id` / `*_key` column → key (the same rule as the backend's inference). */
export function inferPrimaryKey(columns: { name: string }[]): string[] {
  const c = columns[0]?.name ?? "";
  return /^[a-z0-9_]*_(id|key)$/.test(c) ? [c] : [];
}

/** "schema.table.col" | "schema.table.(a,b)" | "table.col" → end (table resolved against the known ids). */
export function parseEnd(s: string, known?: Set<string>): ErEnd {
  const raw = String(s ?? "").trim();
  let table: string;
  let columns: string[];
  const m = /^(.+)\.\(([^)]*)\)$/.exec(raw);
  if (m) {
    table = m[1];
    columns = m[2].split(",").map((c) => c.trim()).filter(Boolean);
  } else {
    const i = raw.lastIndexOf(".");
    table = i > 0 ? raw.slice(0, i) : raw;
    columns = i > 0 ? [raw.slice(i + 1)] : [];
  }
  if (known && !known.has(table)) {
    const hit = [...known].filter((k) => k.endsWith(`.${table}`));
    if (hit.length === 1) table = hit[0];
  }
  return { table, columns };
}

interface RawTable { o: Obj; schema: string; layer: string; store: "uc" | "lakebase"; lane?: string }

const storeOf = (v: unknown, fallback: "uc" | "lakebase"): "uc" | "lakebase" => {
  const s = str(v).toLowerCase();
  return s === "lakebase" || s === "postgres" || s === "pg" ? "lakebase" : s === "uc" || s === "delta" || s === "unity_catalog" ? "uc" : fallback;
};

function collectTables(p: Obj): { raw: RawTable[]; schemaComment: Map<string, string>; schemaFull: Map<string, string> } {
  const raw: RawTable[] = [];
  const schemaComment = new Map<string, string>();
  const schemaFull = new Map<string, string>();
  const fromSchema = (so: Obj, store: "uc" | "lakebase") => {
    const name = str(so.name) || str(so.schema) || str(so.layer);
    if (!name) return false;
    if (str(so.comment)) schemaComment.set(name, str(so.comment));
    if (str(so.full_name)) schemaFull.set(name, str(so.full_name));
    if (!Array.isArray(so.tables)) return false;
    const st = storeOf(so.store, store);
    for (const t of so.tables) {
      const to = obj(t);
      raw.push({ o: to, schema: name, layer: str(so.layer) || str(to.layer), store: storeOf(to.store, st), lane: str(to.lane) || str(so.lane) || undefined });
    }
    return true;
  };

  let nested = false;
  const schemas = p.schemas;
  if (Array.isArray(schemas)) {
    for (const s of schemas) nested = fromSchema(obj(s), "uc") || nested;
  } else if (schemas && typeof schemas === "object") {
    for (const [k, v] of Object.entries(schemas as Obj)) schemaComment.set(k, typeof v === "string" ? v : str(obj(v).comment));
  }
  if (!nested || Array.isArray(p.tables) || (p.tables && typeof p.tables === "object")) {
    const flat: [string | undefined, unknown][] = Array.isArray(p.tables) ? p.tables.map((t) => [undefined, t])
      : Object.entries(obj(p.tables));
    for (const [key, t] of flat) {
      const o = obj(t);
      const id = str(o.table) || key || "";
      const schema = str(o.schema) || (id.includes(".") ? id.split(".").slice(-2, -1)[0] : "");
      if (!schema) continue;
      raw.push({ o: key && !str(o.table) ? { ...o, table: key } : o, schema, layer: str(o.layer), store: storeOf(o.store, "uc"), lane: str(o.lane) || undefined });
    }
  }

  const lb = p.lakebase;
  const lbo = obj(lb);
  const lbItems: unknown[] = Array.isArray(lb) ? lb : Array.isArray(lbo.schemas) ? lbo.schemas : [];
  for (const item of lbItems) {
    const io = obj(item);
    if (Array.isArray(io.tables)) fromSchema(io, "lakebase");
    else if (str(io.name) || str(io.table)) {
      const schema = str(io.schema) || (str(io.table).includes(".") ? str(io.table).split(".")[0] : "pcc");
      raw.push({ o: io, schema, layer: str(io.layer), store: "lakebase", lane: str(io.lane) || undefined });
    }
  }
  if (!Array.isArray(lb) && Array.isArray(lbo.tables)) fromSchema({ ...lbo, name: str(lbo.schema) || str(lbo.name) || "pcc" }, "lakebase");
  return { raw, schemaComment, schemaFull };
}

function toTable(r: RawTable, derivedPk: { v: boolean }, pkMap: Map<string, string[]>): ErTable | null {
  const o = r.o;
  const full = str(o.full_name);
  const tableField = str(o.table);
  let name = str(o.name) || (tableField.includes(".") ? tableField.split(".").pop()! : tableField) || (full ? full.split(".").pop()! : "");
  if (name.includes(".")) name = name.split(".").pop()!;
  if (!name) return null;
  const id = tableField.includes(".") ? tableField.split(".").slice(-2).join(".") : `${r.schema}.${name}`;
  const columns: ErColumn[] = arr(o.columns).map((c) => {
    const co = obj(c);
    return { name: str(co.name) || str(co.column), type: str(co.type) || str(co.data_type) || "?", comment: str(co.comment),
      pk: co.primary_key === true || co.pk === true, nullable: typeof co.nullable === "boolean" ? co.nullable : null };
  }).filter((c) => c.name);
  // Order: a key on the table, then the payload's top-level primary_keys map, then column pk flags, then inference.
  const known = (cols: unknown) => arr(cols).map(String).filter((c) => columns.some((x) => x.name === c));
  const onTable = Array.isArray(o.primary_key);
  const mapped = pkMap.get(id) ?? pkMap.get(`${r.schema}.${name}`);
  let pk: string[] = [];
  let pkSource: ErTable["pkSource"] = null;
  if (onTable && known(o.primary_key).length) {
    pk = known(o.primary_key);
    pkSource = o.primary_key_source === "declared" || o.primary_key_source === "inferred" ? o.primary_key_source : "api";
  } else if (onTable && (o.primary_key_source === "declared" || o.primary_key_source === "none")) {
    pkSource = "declared"; // an explicitly declared empty key ("no single key", e.g. a membership closure)
  } else if (mapped && known(mapped).length) {
    pk = known(mapped);
    pkSource = "declared";
  } else if (columns.some((c) => c.pk)) {
    pk = columns.filter((c) => c.pk).map((c) => c.name);
    pkSource = "api";
  } else if (!name.startsWith("hist_")) {
    pk = inferPrimaryKey(columns);
    pkSource = pk.length ? "derived" : null;
    if (pk.length) derivedPk.v = true;
  }
  for (const c of columns) c.pk = pk.includes(c.name);
  return {
    id, name, label: humanize(name), schema: r.schema, fullName: full || id,
    lane: laneOf(r.schema, r.layer, r.store, r.lane), domain: str(o.domain), store: r.store,
    comment: str(o.comment), rowCount: num(o.row_count) ?? num(o.rows), primaryKey: pk, pkSource,
    producer: str(o.producer) || null, columns,
  };
}

/**
 * FKs by key names (fallback only): a `*_id` / `*_key` column points at the table that owns that key. With several
 * owners (gold + its serving copy, a hist_* table) the owner on the same lane wins, then the nearest lane, then the
 * one named after the key (`request_id` → `remediation_request`), never a hist_* table.
 */
function deriveRelationships(tables: ErTable[], laneIds: string[]): ErRelationship[] {
  const owners = new Map<string, ErTable[]>();
  for (const t of tables) {
    if (t.primaryKey.length !== 1 || t.name.startsWith("hist_")) continue;
    owners.set(t.primaryKey[0], [...(owners.get(t.primaryKey[0]) ?? []), t]);
  }
  const li = (id: string) => laneIds.indexOf(id);
  const pick = (col: string, from: ErTable): ErTable | undefined => {
    const list = (owners.get(col) ?? []).filter((o) => o.id !== from.id);
    if (list.length <= 1) return list[0];
    const stem = col.replace(/_(id|key)$/, "");
    const named = (o: ErTable) => (o.name === stem || o.name === `${stem}s` || o.name.endsWith(`_${stem}`) ? 0 : 1);
    return [...list].sort((a, b) => Math.abs(li(a.lane) - li(from.lane)) - Math.abs(li(b.lane) - li(from.lane)) || named(a) - named(b) || a.id.localeCompare(b.id))[0];
  };
  const out: ErRelationship[] = [];
  for (const t of tables) {
    if (t.name.startsWith("hist_")) continue;
    for (const c of t.columns) {
      if (!/_(id|key)$/.test(c.name) || t.primaryKey.length === 1 && t.primaryKey[0] === c.name) continue;
      const owner = pick(c.name, t);
      if (!owner) continue;
      out.push({ id: `drel-${out.length + 1}`, from: { table: t.id, columns: [c.name] }, to: { table: owner.id, columns: [c.name] },
        label: c.name, kind: "derived" });
    }
  }
  return out;
}

const fact = (label: string, value: string): ErFact => ({ label, value });

/** The architecture of contracts/data_contract.md, used when the payload does not declare one. */
function deriveArchitecture(tables: ErTable[], lanes: ErLane[]): { nodes: ErArchNode[]; edges: ErArchEdge[] } {
  const has = (lane: string) => lanes.some((l) => l.id === lane);
  const inLane = (lane: string) => tables.filter((t) => t.lane === lane);
  const rowsOf = (ts: ErTable[]) => (ts.length && ts.every((t) => t.rowCount !== null) ? ts.reduce((n, t) => n + (t.rowCount ?? 0), 0) : null);
  const targets = (names: string[]) => tables.filter((t) => t.lane === "gold" && names.includes(t.name)).map((t) => t.id);
  const base = { products: [] as string[], logo: null as string | null, facts: [] as ErFact[], items: [] as string[], tables: null as number | null,
    rows: null as number | null, targets: [] as string[], lane: null as string | null };
  const nodes: ErArchNode[] = [
    { ...base, id: "system_tables", label: "System tables", sub: "billing · audit · access · compute · query", kind: "external", zone: "outside", col: 0, row: 0,
      logo: "databricks", mono: "ST", summary: "Databricks system tables: billing, audit, access, compute, lakeflow, query history and data classification",
      facts: [fact("Read by", "collect (every 4 h) and audit (every 30 min) jobs"), fact("Write-back", "No")],
      targets: targets(["cost_daily", "cost_hourly", "privilege_events", "activity", "job_cost", "provisioning_events", "sensitive_tables"]) },
    { ...base, id: "uc_information_schema", label: "UC information_schema", sub: "privileges · ownership", kind: "external", zone: "outside", col: 0, row: 1,
      logo: "unity-catalog", mono: "IS", summary: "Unity Catalog *_privileges views and object owners across the metastore",
      facts: [fact("Read by", "collect job"), fact("Write-back", "No")], targets: targets(["uc_grants"]) },
    { ...base, id: "scim_permissions", label: "SCIM + Permissions", sub: "APIs · identities · groups · ACLs", kind: "external", zone: "outside", col: 0, row: 2,
      logo: "databricks", mono: "SC", summary: "Workspace SCIM (users, groups, service principals, entitlements) and the Permissions API",
      facts: [fact("Read by", "collect job + the in-app fast-lane poller (every 2 min)"), fact("Write-back", "Approval-gated remediation only — live on sandbox objects, dry-run elsewhere")],
      targets: targets(["principals", "group_members", "workspace_acls"]) },
    { ...base, id: "collector", label: "Collector jobs", sub: "setup · collect · audit", kind: "service", zone: "inside", col: 1, row: 0,
      products: ["lakeflow-jobs"], mono: "CJ", summary: "Setup (once), collect every 4 h (snapshot + hist_*), audit every 30 min (privilege events, hourly cost)",
      facts: [fact("Runs as", "the deployer (a workspace admin)")] },
  ];
  const edges: ErArchEdge[] = [
    { id: "darch-system_tables-collector", from: "system_tables", to: "collector", label: "read-only link", kind: "read" },
    { id: "darch-uc_information_schema-collector", from: "uc_information_schema", to: "collector", label: "read-only link", kind: "read" },
    { id: "darch-scim_permissions-collector", from: "scim_permissions", to: "collector", label: "read-only link", kind: "read" },
  ];
  const layer = (lane: string, id: string, col: number, row: number, kind: ErArchNode["kind"]) => {
    const l = lanes.find((x) => x.id === lane)!;
    const ts = inLane(lane);
    nodes.push({ ...base, id, label: l.title, sub: l.storage, kind, zone: "inside", col, row, lane, products: l.products,
      mono: l.title.slice(0, 2).toUpperCase(), summary: l.meaning, facts: [fact("Tables", String(ts.length))], tables: ts.length, rows: rowsOf(ts) });
  };
  if (has("gold")) {
    layer("gold", "gold", 2, 0, "layer");
    edges.push({ id: "darch-collector-gold", from: "collector", to: "gold", label: "snapshot + hist_* history", kind: "flow" });
  }
  if (has("serving")) {
    layer("serving", "serving", 3, 0, "store");
    edges.push({ id: "darch-gold-serving", from: has("gold") ? "gold" : "collector", to: "serving", label: "load_serving · one transaction per table", kind: "publish" });
  }
  nodes.push({ ...base, id: "app", label: "Command Center app", sub: "FastAPI + React on Databricks Apps", kind: "consumer", zone: "inside", col: 4, row: 0,
    products: ["databricks-apps"], mono: "AP", summary: "Reads Lakebase serving → warehouse gold → labelled synthetic; reads never fail" });
  if (has("serving")) edges.push({ id: "darch-serving-app", from: "serving", to: "app", label: "read tier 1", kind: "read" });
  if (has("gold")) {
    edges.push({ id: "darch-gold-app", from: "gold", to: "app", label: "warehouse fallback", kind: "read" });
    nodes.push({ ...base, id: "genie", label: "Genie space", sub: "answers questions, never acts", kind: "consumer", zone: "inside", col: 2, row: 1,
      products: ["genie"], mono: "GE", summary: "Natural-language questions over the row-filtered gold tables" });
    edges.push({ id: "darch-gold-genie", from: "gold", to: "genie", label: "governed questions", kind: "read" });
    edges.push({ id: "darch-genie-app", from: "genie", to: "app", label: "answers only", kind: "read" });
  }
  if (has("app")) {
    // the app-store lane drills into its domains; its node id differs from the consumer "app"
    layer("app", "app_store", 4, 1, "store");
    edges.push({ id: "darch-app-app_store", from: "app", to: "app_store", label: "writes only its own state", kind: "write" });
  }
  if (has("sandbox")) {
    layer("sandbox", "sandbox", 3, 1, "store");
    if (has("app")) edges.push({ id: "darch-app_store-sandbox", from: "app_store", to: "sandbox", label: "approved + signed → live change", kind: "write" });
  }
  return { nodes, edges };
}

/** Normalise the /api/data-model payload (envelope `data`, or the envelope itself) into the generic ErModel. */
export function toErModel(payload: unknown): ErModel {
  let p = obj(payload);
  if (!("schemas" in p) && !("tables" in p) && !("lakebase" in p) && "data" in p) p = obj(p.data);
  const { raw, schemaComment, schemaFull } = collectTables(p);
  const derivedPk = { v: false };
  const pkMap = new Map<string, string[]>(Object.entries(obj(p.primary_keys)).filter(([, v]) => Array.isArray(v)).map(([k, v]) => [k, (v as unknown[]).map(String)]));
  const seen = new Set<string>();
  const tables: ErTable[] = [];
  for (const r of raw) {
    const t = toTable(r, derivedPk, pkMap);
    if (t && !seen.has(t.id)) { seen.add(t.id); tables.push(t); }
  }
  const known = new Set(tables.map((t) => t.id));
  const byId = new Map(tables.map((t) => [t.id, t]));

  // lanes: the payload's own, else the defaults, in collector → app order, then anything unknown
  const declaredLanes = new Map<string, ErLane>();
  for (const l of arr(p.lanes)) {
    const o = obj(l);
    const id = str(o.id);
    if (!id) continue;
    const base = DEFAULT_LANES.find((x) => x.id === id) ?? fallbackLane(id);
    declaredLanes.set(id, {
      ...base, title: str(o.title) || str(o.label) || base.title, tag: str(o.tag) || base.tag, meaning: str(o.meaning) || str(o.summary) || base.meaning,
      storage: str(o.storage) || base.storage, products: arr(o.products).length ? arr(o.products).map(String) : base.products,
      hue: num(o.hue) ?? base.hue, sat: num(o.sat) ?? base.sat,
    });
  }
  const order = [...declaredLanes.keys(), ...LANE_ORDER.filter((x) => !declaredLanes.has(x))];
  const laneIds = [...new Set(tables.map((t) => t.lane))].sort((a, b) => {
    const ia = order.indexOf(a), ib = order.indexOf(b);
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
  });
  const lanes: ErLane[] = laneIds.map((id) => {
    const base = declaredLanes.get(id) ?? DEFAULT_LANES.find((l) => l.id === id) ?? fallbackLane(id);
    if (declaredLanes.has(id)) return base;
    const schemas = [...new Set(tables.filter((t) => t.lane === id).map((t) => t.schema))];
    const comment = schemas.map((s) => schemaComment.get(s)).find(Boolean);
    const store = tables.find((t) => t.lane === id)?.store;
    const where = schemas.map((s) => schemaFull.get(s) || s).join(" · ");
    const storage = where ? (store === "lakebase" ? `Lakebase Postgres · ${where}` : where) : base.storage;
    return { ...base, meaning: comment ? firstSentence(comment) : base.meaning, storage };
  });

  // domains: declared by the payload, else the contract's domain rules, else one per lane
  let derivedDomains = false;
  let domains: ErDomain[] = [];
  const placed = new Set<string>();
  for (const d of arr(p.domains)) {
    const o = obj(d);
    const id = str(o.id) || str(o.name);
    if (!id || domains.some((x) => x.id === id)) continue;
    const ts = arr(o.tables).map((t) => parseEnd(`${String(t)}.x`, known).table).filter((t) => known.has(t) && !placed.has(t));
    ts.forEach((t) => placed.add(t));
    domains.push({ id, name: str(o.name) || id, summary: str(o.summary) || str(o.description) || str(o.comment), tables: ts });
  }
  for (const t of tables) {
    if (placed.has(t.id)) continue;
    let d = domains.find((x) => x.id === t.domain);
    if (!d) {
      derivedDomains = true;
      const rule = DOMAIN_RULES.find((r) => r.tables.includes(t.name.replace(/^hist_/, "")));
      const id = rule ? rule.id : `lane:${t.lane}`;
      d = domains.find((x) => x.id === id);
      if (!d) {
        const lane = lanes.find((l) => l.id === t.lane)!;
        d = rule ? { id, name: rule.name, summary: rule.summary, tables: [] } : { id, name: `${lane.title} · other`, summary: lane.meaning, tables: [] };
        domains.push(d);
      }
    }
    d.tables.push(t.id);
    placed.add(t.id);
  }
  domains = domains.filter((d) => d.tables.length > 0);
  if (derivedDomains) {
    const rank = (id: string) => { const i = DOMAIN_RULES.findIndex((r) => r.id === id); return i < 0 ? 99 : i; };
    domains.sort((a, b) => rank(a.id) - rank(b.id));
  }
  const laneRank = (id: string) => laneIds.indexOf(byId.get(id)!.lane);
  for (const d of domains) {
    d.tables.sort((a, b) => laneRank(a) - laneRank(b));
    for (const t of d.tables) byId.get(t)!.domain = d.id;
  }

  // relationships: declared, else derived by key names
  const cols = new Map(tables.map((t) => [t.id, new Set(t.columns.map((c) => c.name))]));
  const okEnd = (e: ErEnd) => known.has(e.table) && e.columns.length > 0 && e.columns.every((c) => cols.get(e.table)!.has(c));
  let relationships: ErRelationship[] = arr(p.relationships).map((x, i): ErRelationship | null => {
    if (Array.isArray(x)) {
      const [f, t, label] = x.map((v) => str(v));
      return { id: `rel-${i + 1}`, from: parseEnd(f, known), to: parseEnd(t, known), label, kind: "" };
    }
    const o = obj(x);
    const from = str(o.from_table) ? { table: parseEnd(`${str(o.from_table)}.x`, known).table, columns: arr(o.from_columns).map(String) } : parseEnd(str(o.from), known);
    const to = str(o.to_table) ? { table: parseEnd(`${str(o.to_table)}.x`, known).table, columns: arr(o.to_columns).map(String) } : parseEnd(str(o.to), known);
    return { id: str(o.id) || `rel-${i + 1}`, from, to, label: str(o.label), kind: str(o.kind) };
  }).filter((r): r is ErRelationship => !!r && okEnd(r.from) && okEnd(r.to));
  const derivedRels = !Array.isArray(p.relationships);
  if (derivedRels) relationships = deriveRelationships(tables, laneIds);

  // architecture: declared, else the contract's flow
  const a = obj(p.architecture);
  let nodes: ErArchNode[] = arr(a.nodes).map((n, i): ErArchNode | null => {
    const o = obj(n);
    const id = str(o.id);
    if (!id) return null;
    const kind = (["external", "layer", "store", "service", "consumer"].includes(str(o.kind)) ? str(o.kind) : "service") as ErArchNode["kind"];
    const zone = str(o.zone) === "outside" || kind === "external" ? "outside" : "inside";
    const label = str(o.label) || id;
    const facts: ErFact[] = arr(o.facts).map((f) => ({ label: str(obj(f).label), value: str(obj(f).value) })).filter((f) => f.label && f.value);
    const lane = str(o.lane);
    return {
      id, label, sub: str(o.vendor) || str(o.sub) || str(o.schema), kind, zone,
      col: num(o.col) ?? (zone === "outside" ? 0 : i + 1), row: num(o.row) ?? 0,
      lane: lane && laneIds.includes(lane) ? lane : null,
      products: arr(o.products).map(String), logo: str(o.logo) || null,
      mono: str(o.mono) || label.replace(/[^A-Za-z ]/g, "").split(/\s+/).map((w) => w[0] ?? "").join("").slice(0, 2).toUpperCase(),
      summary: str(o.summary) || str(o.detail), facts, items: arr(o.items).map((v) => str(v)).filter(Boolean),
      tables: num(o.tables), rows: num(o.rows), targets: arr(o.targets).map((t) => parseEnd(`${String(t)}.x`, known).table).filter((t) => known.has(t)),
    };
  }).filter((n): n is ErArchNode => !!n);
  const nodeIds = new Set(nodes.map((n) => n.id));
  let edges: ErArchEdge[] = arr(a.edges).map((e, i) => {
    const o = obj(e);
    return { id: str(o.id) || `arch-${i + 1}`, from: str(o.from), to: str(o.to), label: str(o.label), kind: str(o.kind) || "flow" };
  }).filter((e) => nodeIds.has(e.from) && nodeIds.has(e.to) && e.from !== e.to);
  const derivedArch = nodes.length === 0;
  if (derivedArch && tables.length) ({ nodes, edges } = deriveArchitecture(tables, lanes));

  return {
    title: str(a.title) || "Platform Command Center — data model",
    boundary: str(a.boundary) || "Platform Command Center",
    boundaryNote: str(a.boundary_note) || "Gold Delta · Lakebase serving · the app's own store",
    tables, domains, relationships, lanes, architecture: { nodes, edges },
    derived: { domains: derivedDomains, relationships: derivedRels, architecture: derivedArch, primaryKeys: derivedPk.v },
    footnote: str(p.footnote) || "Logical foreign keys are documented joins, not enforced by Delta or the store",
  };
}
