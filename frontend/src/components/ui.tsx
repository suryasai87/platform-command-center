import { ButtonHTMLAttributes, ReactNode } from "react";

type Variant = "primary" | "secondary" | "ghost" | "danger" | "cta";
const VARIANT: Record<Variant, string> = {
  primary: "bg-primary text-primary-foreground hover:bg-primary/90",
  secondary: "border border-border bg-card/60 hover:bg-accent",
  ghost: "hover:bg-accent",
  danger: "bg-destructive text-destructive-foreground hover:bg-destructive/90",
  /** Databricks lava with a glow — key CTAs only */
  cta: "bg-db-lava text-white hover:bg-db-lava/90 shadow-[0_0_22px_hsl(var(--db-lava)/0.3)]",
};

/** Button with the app's variants (type="button" unless overridden). */
export function Button({ variant = "secondary", size = "md", icon, children, className = "", ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: Variant;
  size?: "sm" | "md";
  icon?: ReactNode;
}) {
  return (
    <button type="button" {...rest}
      className={`inline-flex items-center justify-center gap-1.5 rounded-lg font-semibold transition disabled:opacity-45 ${size === "sm" ? "px-2.5 py-1 text-ui-xs" : "px-3.5 py-2 text-ui-sm"} ${VARIANT[variant]} ${className}`}>
      {icon}
      {children}
    </button>
  );
}

/** Segmented control (single choice). */
export function Segmented<T extends string>({ value, options, onChange, label, size = "md" }: {
  value: T;
  options: { value: T; label: ReactNode; title?: string }[];
  onChange: (v: T) => void;
  label: string;
  size?: "sm" | "md";
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-lg border border-border bg-card/50 p-0.5">
      {options.map((o) => {
        const on = o.value === value;
        return (
          <button key={o.value} type="button" role="radio" aria-checked={on} title={o.title} onClick={() => onChange(o.value)}
            className={`rounded-md font-semibold transition ${size === "sm" ? "px-2 py-0.5 text-ui-2xs" : "px-3 py-1 text-ui-xs"} ${on ? "bg-primary text-primary-foreground shadow" : "text-muted-foreground hover:text-foreground"}`}>
            {o.label}
          </button>
        );
      })}
    </div>
  );
}

/** Toggleable filter chip. */
export function FilterChip({ active, onClick, color, children, count }: { active: boolean; onClick: () => void; color?: string; children: ReactNode; count?: number }) {
  return (
    <button type="button" aria-pressed={active} onClick={onClick}
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-ui-xs font-semibold transition ${active ? "border-foreground/30 bg-accent text-foreground" : "border-border text-muted-foreground opacity-60 hover:opacity-100"}`}>
      {color && <span className="h-2 w-2 rounded-full" style={{ background: color }} />}
      {children}
      {count !== undefined && <span className="font-mono text-ui-2xs text-muted-foreground">{count}</span>}
    </button>
  );
}
