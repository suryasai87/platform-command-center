// Small UI primitives so the module has no dependency on the host app's kit. They use only the shared design-token
// utility classes (bg-card, border-border, text-muted-foreground, bg-primary, …) every house app defines.
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { AlertTriangle, LoaderCircle, RotateCcw, X } from "lucide-react";
import { Component, useEffect, useId, useRef, type ButtonHTMLAttributes, type ErrorInfo, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";
import { createPortal } from "react-dom";

export function cx(...c: (string | false | null | undefined)[]): string {
  return c.filter(Boolean).join(" ");
}

export function Btn({ variant = "secondary", busy, icon, children, className, type = "button", ...rest }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "secondary" | "ghost"; busy?: boolean; icon?: ReactNode }) {
  const v = {
    primary: "border-primary bg-primary text-primary-foreground hover:opacity-90",
    secondary: "border-border bg-card text-foreground hover:bg-muted",
    ghost: "border-transparent bg-transparent text-foreground hover:bg-muted",
  }[variant];
  return (
    <button type={type} disabled={rest.disabled || busy} aria-busy={busy || undefined}
      className={cx("inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md border px-2.5 py-1 text-[length:var(--text-ui-sm,12.5px)] font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-55", v, className)} {...rest}>
      {busy ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : icon}
      {children}
    </button>
  );
}

/** Segmented control with radio semantics (arrow keys move the selection). */
export function Segmented<T extends string>({ value, options, onChange, label, testId }: {
  value: T; options: { value: T; label: ReactNode; title?: string }[]; onChange: (v: T) => void; label: string; testId?: string;
}) {
  const id = useId();
  const onKey = (e: ReactKeyboardEvent, i: number) => {
    const d = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const next = options[(i + d + options.length) % options.length];
    onChange(next.value);
    (document.getElementById(`${id}-${next.value}`) as HTMLButtonElement | null)?.focus();
  };
  return (
    <div role="radiogroup" aria-label={label} data-testid={testId} className="inline-flex rounded-lg border border-border bg-muted p-0.5">
      {options.map((o, i) => {
        const active = o.value === value;
        return (
          <button key={o.value} id={`${id}-${o.value}`} type="button" role="radio" aria-checked={active} title={o.title} tabIndex={active ? 0 : -1}
            onClick={() => onChange(o.value)} onKeyDown={(e) => onKey(e, i)} data-testid={testId ? `${testId}-${o.value}` : undefined}
            className={cx("relative rounded-md px-3 py-1.5 text-[length:var(--text-ui-sm,12.5px)] font-semibold transition-colors",
              active ? "text-primary-foreground" : "text-muted-foreground hover:text-foreground")}>
            {active && <motion.span layoutId={`${id}-thumb`} transition={{ type: "spring", stiffness: 500, damping: 30 }} className="absolute inset-0 rounded-md bg-primary" />}
            <span className="relative">{o.label}</span>
          </button>
        );
      })}
    </div>
  );
}

/** Right-side modal drawer: Esc / backdrop closes, focus moves in and returns to the opener. */
export function Drawer({ open, onClose, title, subtitle, children, width = 620, testId = "erd-drawer" }: {
  open: boolean; onClose: () => void; title: ReactNode; subtitle?: ReactNode; children: ReactNode; width?: number; testId?: string;
}) {
  const titleId = useId();
  const panel = useRef<HTMLDivElement>(null);
  const opener = useRef<Element | null>(null);
  const still = useReducedMotion();
  useEffect(() => {
    if (!open) return undefined;
    opener.current = document.activeElement;
    const t = setTimeout(() => { if (panel.current && !panel.current.contains(document.activeElement)) panel.current.focus(); }, 30);
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    document.addEventListener("keydown", onKey);
    return () => {
      clearTimeout(t);
      document.removeEventListener("keydown", onKey);
      const o = opener.current as HTMLElement | null;
      if (o && typeof o.focus === "function") o.focus();
    };
  }, [open, onClose]);
  if (typeof document === "undefined") return null;
  return createPortal(
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <motion.div className="absolute inset-0 bg-[#0b1a2b]/25" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
            transition={{ duration: still ? 0 : 0.2 }} onClick={onClose} aria-hidden />
          <motion.div ref={panel} role="dialog" aria-modal aria-labelledby={titleId} tabIndex={-1} data-testid={testId}
            initial={{ x: still ? 0 : width }} animate={{ x: 0 }} exit={{ x: still ? 0 : width }}
            transition={still ? { duration: 0 } : { type: "spring", stiffness: 260, damping: 30 }}
            style={{ width: `min(100vw, ${width}px)` }} className="relative flex h-full flex-col border-l border-border bg-card shadow-2xl outline-none">
            <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
              <div className="min-w-0">
                <h2 id={titleId} className="break-words text-[length:var(--text-ui-lg,15.5px)] font-bold text-foreground">{title}</h2>
                {subtitle && <p className="mt-0.5 text-[length:var(--text-ui-sm,12.5px)] text-muted-foreground">{subtitle}</p>}
              </div>
              <button type="button" onClick={onClose} aria-label="Close" className="rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground">
                <X size={16} aria-hidden />
              </button>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>,
    document.body,
  );
}

/** Contains a canvas failure (bad payload, a browser without SVG features): the rest of the page keeps working. */
export class ErBoundary extends Component<{ children: ReactNode; resetKey?: string }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  componentDidCatch(error: Error, info: ErrorInfo) {
    console.warn("[data-model explorer]", error.message, info.componentStack?.split("\n")[1]?.trim());
  }
  componentDidUpdate(prev: { resetKey?: string }) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div role="alert" data-testid="erd-error" className="flex items-start gap-3 rounded-lg border border-border bg-card p-4">
        <AlertTriangle size={16} className="mt-0.5 shrink-0 text-warning" aria-hidden />
        <div className="min-w-0 flex-1">
          <div className="text-[length:var(--text-ui-md,13.5px)] font-bold">The diagram could not be drawn</div>
          <p className="mt-0.5 text-[length:var(--text-ui-sm,12.5px)] text-muted-foreground">The table listing below is unaffected. {this.state.error.message}</p>
        </div>
        <Btn icon={<RotateCcw size={12} aria-hidden />} onClick={() => this.setState({ error: null })}>Retry</Btn>
      </div>
    );
  }
}
