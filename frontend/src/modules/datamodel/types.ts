// The generic ER model the explorer draws. An app-specific adapter (see adapter.ts for the MAPA one) turns its own
// data-model payload into this shape; nothing below knows about MAPA.

/** The four zoom levels, top to bottom. */
export type ErLevel = "architecture" | "domain" | "entity" | "column";
export const LEVELS: readonly ErLevel[] = ["architecture", "domain", "entity", "column"];
export const LEVEL_META: Record<ErLevel, { label: string; file: string; hint: string }> = {
  architecture: { label: "Architecture", file: "architecture", hint: "Systems of record outside the boundary, the Databricks components inside it, and how data moves" },
  domain: { label: "Domains", file: "domains", hint: "One box per business domain, placed on the layers it spans. Click a domain to zoom into its entities" },
  entity: { label: "Entities", file: "entities", hint: "Every table in plain language, grouped by domain within each layer. Click an entity to zoom into its columns" },
  column: { label: "Columns", file: "columns", hint: "Every table with its columns, types, keys and labelled logical foreign keys. Click a table for details" },
};

export interface ErColumn {
  name: string;
  type: string;
  comment: string;
  pk: boolean;
  /** null when the source does not say. */
  nullable: boolean | null;
}

export interface ErTable {
  /** Unique id across stores, e.g. "gold_decision.dim_scenario" or "gtn_ops.slice_approval". */
  id: string;
  name: string;
  /** Plain-language label for the entity view. */
  label: string;
  schema: string;
  /** Physical / fully qualified name (catalog.schema.table). */
  fullName: string;
  lane: string;
  domain: string;
  store: "uc" | "lakebase";
  comment: string;
  rowCount: number | null;
  primaryKey: string[];
  pkSource: "declared" | "inferred" | "api" | "derived" | null;
  producer: string | null;
  columns: ErColumn[];
}

export interface ErDomain {
  id: string;
  name: string;
  summary: string;
  /** Table ids, in display order. */
  tables: string[];
}

export interface ErEnd { table: string; columns: string[] }
export interface ErRelationship { id: string; from: ErEnd; to: ErEnd; label: string; kind: string }

export interface ErLane {
  id: string;
  title: string;
  /** Small uppercase tag ("raw feeds"). */
  tag: string;
  meaning: string;
  /** Every lane colour derives from hue + saturation (light and dark variants). */
  hue: number;
  sat: number;
  /** Product keys (see PRODUCTS) shown as badges on the lane. */
  products: string[];
  /** Where the lane's records live, in one line. */
  storage: string;
}

export interface ErProduct { key: string; label: string; role: string }

export interface ErFact { label: string; value: string }

export interface ErArchNode {
  id: string;
  label: string;
  /** Second line (vendor / role in two words). */
  sub: string;
  kind: "external" | "layer" | "store" | "service" | "consumer";
  zone: "outside" | "inside";
  /** Grid position. Outside nodes stack in column 0 (left panel); inside nodes use columns ≥ 1. */
  col: number;
  row: number;
  /** Lane this node drills into (Architecture → Domains). */
  lane: string | null;
  products: string[];
  /** Logo key for an outside system (falls back to the monogram). */
  logo: string | null;
  mono: string;
  summary: string;
  facts: ErFact[];
  items: string[];
  tables: number | null;
  rows: number | null;
  /** Tables that hold this system's data (outside systems → dashed links on the ER levels). */
  targets: string[];
}

export interface ErArchEdge { id: string; from: string; to: string; label: string; kind: string }

export interface ErModel {
  title: string;
  /** Name of the platform boundary ("Databricks"). */
  boundary: string;
  boundaryNote: string;
  tables: ErTable[];
  domains: ErDomain[];
  relationships: ErRelationship[];
  lanes: ErLane[];
  architecture: { nodes: ErArchNode[]; edges: ErArchEdge[] };
  /** What the adapter had to derive client-side because the payload did not carry it. */
  derived: { domains: boolean; relationships: boolean; architecture: boolean; primaryKeys: boolean };
  /** Footer note on exports ("Synthetic data …"). */
  footnote: string;
}

/** What the user is zoomed onto. */
export interface ErFocus { lane?: string; domain?: string; table?: string }
