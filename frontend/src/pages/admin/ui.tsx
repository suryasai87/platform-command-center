// Admin-page building blocks: success toasts, form fields, the write-error panel (shows the API's detail and code)
// and the 409 → plain-language mapping every tab uses.
import { AnimatePresence, motion } from "framer-motion";
import { AlertTriangle, CheckCircle2, ExternalLink, X } from "lucide-react";
import { createContext, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes, useCallback, useContext, useId, useMemo, useRef, useState } from "react";
import { ApiError, errorMessage } from "../../lib/api";

// ---------------------------------------------------------------- toasts
interface Toast { id: number; tone: "success" | "error"; text: string; link?: { href: string; label: string } }
const ToastCtx = createContext<{ push: (t: Omit<Toast, "id">) => void } | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const seq = useRef(0);
  const dismiss = useCallback((id: number) => setToasts((ts) => ts.filter((t) => t.id !== id)), []);
  const push = useCallback((t: Omit<Toast, "id">) => {
    const id = ++seq.current;
    setToasts((ts) => [...ts.slice(-3), { ...t, id }]);
    setTimeout(() => dismiss(id), t.tone === "error" ? 8000 : 5000);
  }, [dismiss]);
  const value = useMemo(() => ({ push }), [push]);
  return (
    <ToastCtx.Provider value={value}>
      {children}
      <div className="pointer-events-none fixed bottom-4 right-4 z-[1100] flex w-[min(92vw,380px)] flex-col gap-2" aria-live="polite">
        <AnimatePresence initial={false}>
          {toasts.map((t) => (
            <motion.div key={t.id} layout initial={{ opacity: 0, y: 12, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, x: 24 }}
              transition={{ type: "spring", stiffness: 500, damping: 30 }} role="status" data-testid="toast" data-tone={t.tone}
              className={`pointer-events-auto flex items-start gap-2 rounded-lg border bg-popover px-3 py-2.5 text-ui-sm shadow-2xl ${t.tone === "success" ? "border-success/40" : "border-destructive/40"}`}>
              {t.tone === "success" ? <CheckCircle2 size={16} className="mt-px shrink-0 text-success" /> : <AlertTriangle size={16} className="mt-px shrink-0 text-destructive" />}
              <div className="min-w-0 flex-1">
                <div className="break-words">{t.text}</div>
                {t.link && <a href={t.link.href} target="_blank" rel="noreferrer" className="mt-0.5 inline-flex items-center gap-1 text-ui-xs font-semibold text-info hover:underline">{t.link.label} <ExternalLink size={11} /></a>}
              </div>
              <button type="button" onClick={() => dismiss(t.id)} aria-label="Dismiss" className="rounded p-0.5 text-muted-foreground hover:text-foreground"><X size={14} /></button>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </ToastCtx.Provider>
  );
}

export function useToast() {
  const v = useContext(ToastCtx);
  return v ?? { push: () => {} };
}

// ---------------------------------------------------------------- write errors
/** Plain-language text for the conflict codes the admin endpoints return (409). */
export const CONFLICT_TEXT: Record<string, string> = {
  bootstrap_admin: "This admin comes from the deployment (PCC_PLATFORM_ADMINS) and cannot be revoked in the app.",
  last_admin: "At least one platform admin must remain — grant the role to someone else first.",
  version_conflict: "Someone else changed this since you loaded it. Reload to see their change, then re-apply yours.",
  stale: "Someone else changed this since you loaded it. Reload to see their change, then re-apply yours.",
  duplicate: "That entry already exists.",
  already_exists: "That entry already exists.",
  already_granted: "That person already holds this role.",
};

/** The message a write failure shows: the plain-language text for a known 409 code, then the API's own detail. */
export function writeErrorText(e: unknown): string {
  if (e instanceof ApiError) {
    const known = CONFLICT_TEXT[e.code];
    if (known) return e.detail && e.detail !== known ? `${known} (${e.detail})` : known;
    if (e.status === 409 && !known) return e.detail || "This conflicts with the current state — reload and try again.";
  }
  return errorMessage(e);
}

export function isConflict(e: unknown): boolean {
  return e instanceof ApiError && e.status === 409;
}

/** Inline error under a form: the message plus the HTTP status and code, so the admin can quote it. */
export function WriteError({ error, onDismiss, testId = "write-error", children }: { error: unknown; onDismiss?: () => void; testId?: string; children?: ReactNode }) {
  if (!error) return null;
  const e = error instanceof ApiError ? error : null;
  return (
    <div role="alert" data-testid={testId} className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/8 px-3 py-2 text-ui-xs">
      <AlertTriangle size={14} className="mt-px shrink-0 text-destructive" />
      <div className="min-w-0 flex-1 space-y-1">
        <div className="font-semibold text-destructive">{writeErrorText(error)}</div>
        {e && <div className="font-mono text-ui-2xs text-muted-foreground">HTTP {e.status || "network"} · {e.code}</div>}
        {children}
      </div>
      {onDismiss && <button type="button" onClick={onDismiss} aria-label="Dismiss error" className="rounded p-0.5 text-muted-foreground hover:text-foreground"><X size={13} /></button>}
    </div>
  );
}

// ---------------------------------------------------------------- fields
const INPUT = "w-full rounded-lg border border-border bg-card/60 px-3 py-2 text-ui-sm outline-none transition focus:border-ring disabled:opacity-50";

export function Field({ label, hint, error, children, className = "" }: { label: ReactNode; hint?: ReactNode; error?: ReactNode; children: (id: string) => ReactNode; className?: string }) {
  const id = useId();
  return (
    <div className={`space-y-1 ${className}`}>
      <label htmlFor={id} className="block text-ui-xs font-semibold">{label}</label>
      {children(id)}
      {error ? <p className="text-ui-2xs font-semibold text-destructive" role="alert">{error}</p> : hint ? <p className="text-ui-2xs text-muted-foreground">{hint}</p> : null}
    </div>
  );
}

export function TextInput(props: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={`${INPUT} ${props.className ?? ""}`} />;
}

export function Select(props: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select {...props} className={`${INPUT} pr-8 ${props.className ?? ""}`} />;
}

export function TextArea(props: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...props} className={`${INPUT} ${props.className ?? ""}`} />;
}

/** Accessible on/off switch (native checkbox underneath). */
export function Switch({ checked, onChange, label, disabled, testId }: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean; testId?: string }) {
  return (
    <label className={`inline-flex items-center gap-2 text-ui-xs ${disabled ? "opacity-50" : "cursor-pointer"}`}>
      <input type="checkbox" className="peer sr-only" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} aria-label={label} data-testid={testId} />
      <span aria-hidden className={`relative h-4.5 w-8 rounded-full transition peer-focus-visible:ring-2 peer-focus-visible:ring-ring ${checked ? "bg-success" : "bg-muted-foreground/35"}`}
        style={{ height: 18 }}>
        <span className={`absolute top-0.5 h-3.5 w-3.5 rounded-full bg-white shadow transition-all ${checked ? "left-4" : "left-0.5"}`} />
      </span>
      <span className="sr-only">{label}</span>
    </label>
  );
}

/** Small "who / when" line for audited config rows. */
export function ByLine({ by, at }: { by?: string | null; at?: string | null }) {
  if (!by && !at) return null;
  return <span className="text-ui-2xs text-muted-foreground">{by ? `by ${by}` : ""}{by && at ? " · " : ""}{at ? new Date(at).toISOString().slice(0, 16).replace("T", " ") + " UTC" : ""}</span>;
}

export const isEmail = (v: string) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.trim());
