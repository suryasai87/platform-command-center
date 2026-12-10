// Presentation defaults for the Platform Command Center data model: Databricks products (badges + legend) and the
// swimlanes the collector → app path runs through. The adapter places each table on one of these lanes; a payload
// may also send its own `lanes` (same shape) and they win.
import type { ErLane, ErProduct } from "./types";

export const PRODUCTS: Record<string, ErProduct> = {
  "unity-catalog": { key: "unity-catalog", label: "Unity Catalog", role: "Governed gold tables, row filters, comments and lineage" },
  "delta-lake": { key: "delta-lake", label: "Delta Lake", role: "Open table format of the gold snapshots and their hist_* history" },
  lakebase: { key: "lakebase", label: "Lakebase", role: "Managed Postgres: the serving copy the app reads and the app's own state" },
  genie: { key: "genie", label: "Genie", role: "Natural-language questions over the gold tables; answers only, never acts" },
  "databricks-apps": { key: "databricks-apps", label: "Databricks Apps", role: "The app itself: reads governed data, writes only its own state" },
  "lakeflow-jobs": { key: "lakeflow-jobs", label: "Lakeflow Jobs", role: "Setup, collect, audit and executor jobs" },
  databricks: { key: "databricks", label: "Databricks", role: "The platform the telemetry comes from" },
};

/** Products the legend explains, in order. */
export const LEGEND_PRODUCTS = ["unity-catalog", "delta-lake", "lakebase", "genie", "databricks-apps"];

/** Collector output → app input, in reading order: gold (Delta) → Lakebase serving → the app store (+ the sandbox). */
export const DEFAULT_LANES: ErLane[] = [
  { id: "gold", title: "UC gold", tag: "Delta · row-filtered", hue: 40, sat: 88, products: ["unity-catalog", "delta-lake"],
    meaning: "The collector's current snapshot plus append-only hist_* history; every table carries the pcc_reader() row filter",
    storage: "Unity Catalog Delta tables" },
  { id: "serving", title: "Lakebase serving", tag: "read path", hue: 183, sat: 70, products: ["lakebase"],
    meaning: "A copy of every serve:yes gold table, reloaded in one transaction per table so readers never see it empty",
    storage: "Lakebase Postgres · pcc_serving" },
  { id: "app", title: "Lakebase app store", tag: "write path", hue: 263, sat: 62, products: ["lakebase", "databricks-apps"],
    meaning: "The app's own state: roles, alerts, remediation requests, approvals, one-use tokens and the hash-chained audit",
    storage: "Lakebase Postgres · pcc" },
  { id: "sandbox", title: "Remediation sandbox", tag: "live target", hue: 145, sat: 55, products: ["unity-catalog", "delta-lake"],
    meaning: "Synthetic tables, inert service principals and a small warehouse: the only objects remediation changes for real",
    storage: "Unity Catalog Delta tables" },
];


/** A lane for a layer the defaults do not know (kept neutral so it never looks like a status colour). */
export function fallbackLane(id: string): ErLane {
  return { id, title: id.charAt(0).toUpperCase() + id.slice(1), tag: "layer", hue: 220, sat: 10, products: ["unity-catalog"],
    meaning: "", storage: "" };
}
