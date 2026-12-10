// Cardinality and FK lookups derived from the keys (ported from the IQVIA ERD). "from" is the referencing end.
import type { ErEnd, ErModel } from "./types";

export interface Relation {
  id: string;
  from: ErEnd;
  to: ErEnd;
  label: string;
  kind: string;
  /** true = "many" end (crow's foot), false = "one" end (bar). */
  fromMany: boolean;
  toMany: boolean;
  self: boolean;
}

function sameSet(a: string[], b: string[]): boolean {
  if (a.length === 0 || a.length !== b.length) return false;
  const s = new Set(b);
  return a.every((x) => s.has(x));
}

function subset(a: string[], b: string[]): boolean {
  const s = new Set(b);
  return a.length > 0 && a.every((x) => s.has(x));
}

/**
 * The referencing end is "one" only when its columns are exactly its table's primary key (1:1, e.g. a published
 * snapshot of a system-of-record row). The referenced end is "one" when its columns sit inside its primary key.
 */
export function relationsOf(model: Pick<ErModel, "tables" | "relationships">): Relation[] {
  const pk = new Map(model.tables.map((t) => [t.id, t.primaryKey]));
  return model.relationships.map((r) => {
    const fromPk = pk.get(r.from.table) ?? [];
    const toPk = pk.get(r.to.table) ?? [];
    return {
      id: r.id, from: r.from, to: r.to, label: r.label, kind: r.kind,
      fromMany: !sameSet(r.from.columns, fromPk),
      toMany: !sameSet(r.to.columns, toPk) && !subset(r.to.columns, toPk),
      self: r.from.table === r.to.table,
    };
  });
}

/** "tableId.column" → ["target tableId.cols"] for every referencing column. */
export function fkTargetsOf(rels: Relation[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const add = (k: string, v: string) => out.set(k, [...(out.get(k) ?? []), v]);
  for (const r of rels) {
    const [ref, tgt] = r.fromMany || !r.toMany ? [r.from, r.to] : [r.to, r.from];
    for (const c of ref.columns) add(`${ref.table}.${c}`, `${tgt.table}.${tgt.columns.join(",")}`);
  }
  return out;
}

export function cardinalityText(r: Relation): string {
  return `${r.fromMany ? "N" : "1"}:${r.toMany ? "N" : "1"}`;
}

export const endText = (e: ErEnd) => `${e.table}.${e.columns.length === 1 ? e.columns[0] : `(${e.columns.join(", ")})`}`;
