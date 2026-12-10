import { ReactNode, useId, useRef } from "react";

export interface TabItem<T extends string = string> { id: T; label: ReactNode; count?: number; icon?: ReactNode; disabled?: boolean }

/** Accessible tab list (arrow keys move between tabs). Render the active panel yourself, or pass `children`. */
export function Tabs<T extends string>({ tabs, value, onChange, children, label = "Tabs", testId = "tabs" }: {
  tabs: TabItem<T>[];
  value: T;
  onChange: (id: T) => void;
  children?: ReactNode;
  label?: string;
  testId?: string;
}) {
  const id = useId();
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const enabled = tabs.filter((t) => !t.disabled);
  const move = (dir: 1 | -1) => {
    const i = enabled.findIndex((t) => t.id === value);
    const next = enabled[(i + dir + enabled.length) % enabled.length];
    if (next) {
      onChange(next.id);
      refs.current[tabs.indexOf(next)]?.focus();
    }
  };
  return (
    <div data-testid={testId}>
      <div role="tablist" aria-label={label} className="flex gap-1 overflow-x-auto border-b border-border"
        onKeyDown={(e) => { if (e.key === "ArrowRight") move(1); if (e.key === "ArrowLeft") move(-1); }}>
        {tabs.map((t, i) => {
          const on = t.id === value;
          return (
            <button key={t.id} ref={(el) => { refs.current[i] = el; }} type="button" role="tab" id={`${id}-${t.id}`}
              aria-selected={on} aria-controls={`${id}-panel`} tabIndex={on ? 0 : -1} disabled={t.disabled}
              onClick={() => onChange(t.id)} data-testid={`tab-${t.id}`}
              className={`relative -mb-px inline-flex items-center gap-1.5 whitespace-nowrap border-b-2 px-3 py-2 text-ui-sm font-semibold transition disabled:opacity-40
                ${on ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}`}>
              {t.icon}
              {t.label}
              {t.count !== undefined && <span className="rounded-full bg-muted px-1.5 font-mono text-ui-2xs text-muted-foreground">{t.count}</span>}
            </button>
          );
        })}
      </div>
      {children !== undefined && <div role="tabpanel" id={`${id}-panel`} aria-labelledby={`${id}-${value}`} className="pt-4">{children}</div>}
    </div>
  );
}
