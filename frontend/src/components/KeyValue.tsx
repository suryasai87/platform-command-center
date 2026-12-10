import { ReactNode } from "react";

export interface KeyValueItem { label: ReactNode; value: ReactNode; mono?: boolean; hint?: ReactNode; wide?: boolean }

/** Label / value grid (detail drawers). `columns` 1–3; `wide` items span the full row. Empty values show "—". */
export function KeyValue({ items, columns = 2, testId = "key-value" }: { items: KeyValueItem[]; columns?: 1 | 2 | 3; testId?: string }) {
  const grid = columns === 1 ? "grid-cols-1" : columns === 3 ? "sm:grid-cols-3" : "sm:grid-cols-2";
  return (
    <dl className={`grid grid-cols-1 gap-x-5 gap-y-3 ${grid}`} data-testid={testId}>
      {items.map((it, i) => (
        <div key={i} className={`min-w-0 ${it.wide ? "sm:col-span-full" : ""}`}>
          <dt className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">{it.label}</dt>
          <dd className={`mt-0.5 break-words text-ui-sm ${it.mono ? "font-mono" : ""}`}>
            {it.value === null || it.value === undefined || it.value === "" ? <span className="text-muted-foreground">—</span> : it.value}
          </dd>
          {it.hint && <div className="mt-0.5 text-ui-2xs text-muted-foreground">{it.hint}</div>}
        </div>
      ))}
    </dl>
  );
}
