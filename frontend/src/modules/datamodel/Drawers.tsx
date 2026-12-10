// Click a table (Columns level) → TableDrawer: columns with types, keys, comments and FK targets, the relationships
// with cardinality, and the outside systems behind it. Click an architecture node → ArchDrawer: role, what the app
// reads and writes, write-back, items, and the flows in and out.
import { ArrowRight, KeyRound, Link2, ZoomIn } from "lucide-react";
import { useMemo } from "react";
import { PRODUCTS } from "./config";
import { LogoChip } from "./paint";
import { cardinalityText, endText, fkTargetsOf, relationsOf } from "./relations";
import type { ErEnd } from "./types";
import type { ErModel } from "./types";
import { Btn, Drawer, cx } from "./ui";

function Heading({ children }: { children: string }) {
  return <h3 className="mb-2 mt-6 text-[length:var(--text-ui-2xs,10.5px)] font-semibold uppercase tracking-[0.14em] text-muted-foreground first:mt-0">{children}</h3>;
}

function Facts({ items }: { items: { label: string; value: string; mono?: boolean }[] }) {
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-3 sm:grid-cols-2">
      {items.map((it) => (
        <div key={it.label} className="min-w-0">
          <dt className="text-[length:var(--text-ui-2xs,10.5px)] font-semibold uppercase tracking-[0.08em] text-muted-foreground">{it.label}</dt>
          <dd className={cx("mt-0.5 break-words text-[length:var(--text-ui-sm,12.5px)] font-semibold text-foreground", it.mono && "font-mono")}>{it.value}</dd>
        </div>
      ))}
    </dl>
  );
}

const fmt = (n: number) => n.toLocaleString("en-US");
/** "dim_scenario.scenario_id" (the schema is in the tooltip). */
const shortEnd = (e: ErEnd) => endText({ ...e, table: e.table.split(".").pop() ?? e.table });

export function TableDrawer({ tableId, model, onClose, onOpen }: {
  tableId: string | null; model: ErModel; onClose: () => void; onOpen: (id: string) => void;
}) {
  const table = useMemo(() => model.tables.find((t) => t.id === tableId) ?? null, [model, tableId]);
  const rels = useMemo(() => relationsOf(model), [model]);
  const fk = useMemo(() => fkTargetsOf(rels), [rels]);
  if (!table) return <Drawer open={false} onClose={onClose} title="">{null}</Drawer>;
  const domain = model.domains.find((d) => d.id === table.domain);
  const lane = model.lanes.find((l) => l.id === table.lane);
  const outgoing = rels.filter((r) => r.from.table === table.id);
  const incoming = rels.filter((r) => r.to.table === table.id && r.from.table !== table.id);
  const systems = model.architecture.nodes.filter((n) => n.zone === "outside" && n.targets.includes(table.id));
  const logo = table.store === "lakebase" ? "lakebase" : "unity-catalog";
  const pkNote = table.pkSource === "declared" ? "declared" : table.pkSource === "inferred" || table.pkSource === "derived" ? "inferred: leading *_id / *_key column" : table.pkSource === "api" ? "from the store" : "";
  return (
    <Drawer open onClose={onClose} width={680} testId="erd-table-drawer" title={<span className="font-mono">{table.name}</span>}
      subtitle={`${table.label} · ${domain?.name ?? table.domain} · ${lane?.title ?? table.lane}`}>
      {table.comment && <p className="text-[length:var(--text-ui-sm,12.5px)] text-muted-foreground">{table.comment}</p>}
      <div className="mt-3 flex flex-wrap gap-2">
        <span className="inline-flex items-center gap-1.5 rounded-full border border-border px-2 py-0.5 text-[length:var(--text-ui-xs,11.5px)] font-medium" title={PRODUCTS[logo].role}>
          <LogoChip name={logo} size={13} label={PRODUCTS[logo].label} className="rounded-full" /> {PRODUCTS[logo].label}
        </span>
        {lane && <span className="inline-flex items-center rounded-full border border-border px-2 py-0.5 text-[length:var(--text-ui-xs,11.5px)] font-medium">{lane.title} · {lane.tag}</span>}
      </div>
      <div className="mt-4">
        <Facts items={[
          { label: "Primary key", value: `${table.primaryKey.join(", ") || "—"}${pkNote ? ` (${pkNote})` : ""}`, mono: true },
          { label: "Columns", value: String(table.columns.length) },
          { label: "Rows now", value: table.rowCount === null ? "—" : fmt(table.rowCount) },
          { label: "Full name", value: table.fullName, mono: true },
          ...(table.producer ? [{ label: "Produced by", value: table.producer, mono: true }] : []),
          { label: "Domain", value: domain?.name ?? table.domain },
        ]} />
      </div>

      <Heading>Columns</Heading>
      <div className="overflow-hidden rounded-lg border border-border">
        <table className="w-full text-[length:var(--text-ui-xs,11.5px)]" aria-label={`Columns of ${table.name}`}>
          <thead className="bg-muted text-left text-muted-foreground">
            <tr><th className="px-2.5 py-1.5 font-semibold">Column</th><th className="px-2.5 py-1.5 font-semibold">Type</th><th className="px-2.5 py-1.5 font-semibold">Comment · keys</th></tr>
          </thead>
          <tbody>
            {table.columns.map((c) => {
              const target = fk.get(`${table.id}.${c.name}`);
              return (
                <tr key={c.name} className="border-t border-border align-top">
                  <td className="px-2.5 py-1">
                    <span className="inline-flex items-center gap-1.5 font-mono">
                      {c.pk ? <KeyRound size={11} className="text-warning" aria-label="primary key" /> : target ? <Link2 size={11} className="text-primary" aria-label="foreign key" /> : <span className="w-[11px]" />}
                      <span className={cx(c.pk && "font-semibold")}>{c.name}</span>
                    </span>
                  </td>
                  <td className="px-2.5 py-1 font-mono text-muted-foreground">{c.type}{c.nullable === false ? " · not null" : ""}</td>
                  <td className="px-2.5 py-1">
                    <span className="text-muted-foreground">{c.comment}</span>
                    <span className="ml-1 inline-flex flex-wrap gap-1">
                      {c.pk && <span className="rounded bg-muted px-1.5 text-[10px] font-semibold text-muted-foreground">PK</span>}
                      {target?.map((x) => <span key={x} className="rounded bg-muted px-1.5 font-mono text-[10px] font-semibold text-muted-foreground">FK → {x}</span>)}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <Heading>Relationships</Heading>
      {outgoing.length + incoming.length === 0 ? <p className="text-[length:var(--text-ui-xs,11.5px)] text-muted-foreground">No declared relationships.</p> : (
        <ul className="grid gap-1.5 text-[length:var(--text-ui-xs,11.5px)]" data-testid="erd-drawer-relationships">
          {[...outgoing.map((r) => ({ r, out: true })), ...incoming.map((r) => ({ r, out: false }))].map(({ r, out }) => (
            <li key={r.id + String(out)} className="flex flex-wrap items-center gap-1.5">
              <span className={cx("rounded px-1.5 font-mono text-[10px] font-bold", out ? "bg-primary text-primary-foreground" : "bg-muted text-muted-foreground")}>{cardinalityText(r)}</span>
              <button type="button" className="font-mono font-medium hover:underline" title={endText(r.from)} onClick={() => onOpen(r.from.table)}>{shortEnd(r.from)}</button>
              <ArrowRight size={12} className="text-muted-foreground" aria-hidden />
              <button type="button" className="font-mono font-medium hover:underline" title={endText(r.to)} onClick={() => onOpen(r.to.table)}>{shortEnd(r.to)}</button>
              <span className="text-muted-foreground">· {r.label}</span>
            </li>
          ))}
        </ul>
      )}
      <p className="mt-2 text-[length:var(--text-ui-2xs,10.5px)] text-muted-foreground">Logical foreign keys: documented, not enforced by the store.</p>

      {systems.length > 0 && (
        <>
          <Heading>Platform sources behind it (outside the app boundary)</Heading>
          <ul className="grid gap-1.5 text-[length:var(--text-ui-xs,11.5px)]">
            {systems.map((s) => <li key={s.id}><b>{s.label}</b> <span className="text-muted-foreground">· {s.sub}{s.summary ? ` · ${s.summary}` : ""}</span></li>)}
          </ul>
        </>
      )}
    </Drawer>
  );
}

export function ArchDrawer({ nodeId, model, onClose, onZoom }: {
  nodeId: string | null; model: ErModel; onClose: () => void; onZoom: (lane: string) => void;
}) {
  const node = model.architecture.nodes.find((n) => n.id === nodeId) ?? null;
  if (!node) return <Drawer open={false} onClose={onClose} title="">{null}</Drawer>;
  const label = (id: string) => model.architecture.nodes.find((n) => n.id === id)?.label ?? id;
  const ins = model.architecture.edges.filter((e) => e.to === node.id);
  const outs = model.architecture.edges.filter((e) => e.from === node.id);
  const targets = node.targets.map((t) => model.tables.find((x) => x.id === t)).filter((t): t is NonNullable<typeof t> => !!t);
  return (
    <Drawer open onClose={onClose} width={600} testId="erd-arch-drawer" title={node.label}
      subtitle={[node.sub, node.zone === "outside" ? "outside the boundary" : `inside ${model.boundary}`].filter(Boolean).join(" · ")}>
      {node.summary && <p className="text-[length:var(--text-ui-sm,12.5px)] text-muted-foreground">{node.summary}</p>}
      {node.products.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-2">
          {node.products.map((k) => (
            <span key={k} className="inline-flex items-center gap-1.5 rounded-full border border-border px-2 py-0.5 text-[length:var(--text-ui-xs,11.5px)] font-medium" title={PRODUCTS[k]?.role}>
              <LogoChip name={k} size={13} label={PRODUCTS[k]?.label ?? k} className="rounded-full" /> {PRODUCTS[k]?.label ?? k}
            </span>
          ))}
        </div>
      )}
      {node.facts.length > 0 && <div className="mt-4"><Facts items={node.facts} /></div>}
      {node.lane && (
        <div className="mt-4"><Btn variant="primary" icon={<ZoomIn size={14} aria-hidden />} onClick={() => onZoom(node.lane!)}>Zoom into its domains</Btn></div>
      )}
      {node.items.length > 0 && (
        <>
          <Heading>Includes</Heading>
          <ul className="grid gap-1 text-[length:var(--text-ui-xs,11.5px)]">{node.items.map((i) => <li key={i} className="font-mono">{i}</li>)}</ul>
        </>
      )}
      {targets.length > 0 && (
        <>
          <Heading>Lands in</Heading>
          <ul className="grid gap-1 text-[length:var(--text-ui-xs,11.5px)]">{targets.map((t) => <li key={t.id}><span className="font-mono">{t.id}</span> <span className="text-muted-foreground">· {t.label}</span></li>)}</ul>
        </>
      )}
      {ins.length + outs.length > 0 && (
        <>
          <Heading>Flows</Heading>
          <ul className="grid gap-1.5 text-[length:var(--text-ui-xs,11.5px)]">
            {[...ins, ...outs].map((e) => (
              <li key={e.id} className="flex flex-wrap items-center gap-1.5">
                <b>{label(e.from)}</b><ArrowRight size={12} className="text-muted-foreground" aria-hidden /><b>{label(e.to)}</b>
                <span className="text-muted-foreground">· {e.label}</span>
              </li>
            ))}
          </ul>
        </>
      )}
    </Drawer>
  );
}
