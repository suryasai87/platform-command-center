import { AnimatePresence, motion } from "framer-motion";
import { AlertTriangle, X } from "lucide-react";
import { ReactNode, useEffect, useId, useRef, useState } from "react";
import { errorMessage } from "../lib/api";
import { Button } from "./ui";

/** Centered modal dialog. Escape / overlay click / ✕ close it (unless `dismissable` is false). */
export function Modal({ open, onClose, title, children, footer, width = 520, dismissable = true, testId = "modal" }: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  width?: number;
  dismissable?: boolean;
  testId?: string;
}) {
  const id = useId();
  const box = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape" && dismissable) onClose(); };
    document.addEventListener("keydown", onKey);
    box.current?.focus();
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose, dismissable]);
  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-[950] grid place-items-center p-4">
          <motion.div className="absolute inset-0 bg-black/55" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
            onClick={dismissable ? onClose : undefined} aria-hidden="true" />
          <motion.div ref={box} role="dialog" aria-modal="true" aria-labelledby={`${id}-title`} tabIndex={-1} data-testid={testId}
            initial={{ opacity: 0, y: 12, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: 8 }}
            transition={{ duration: 0.25, ease: "easeOut" }}
            className="relative w-full rounded-xl border border-border bg-popover text-popover-foreground shadow-2xl outline-none" style={{ maxWidth: width }}>
            <div className="flex items-start justify-between gap-3 px-5 pt-4">
              <h2 id={`${id}-title`} className="text-ui-lg font-bold leading-snug">{title}</h2>
              {dismissable && (
                <button type="button" onClick={onClose} aria-label="Close" className="rounded-md p-1 text-muted-foreground hover:bg-accent hover:text-foreground"><X size={17} /></button>
              )}
            </div>
            <div className="px-5 py-3 text-ui-sm">{children}</div>
            {footer && <div className="flex flex-wrap items-center justify-end gap-2 border-t border-border px-5 py-3">{footer}</div>}
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}

/**
 * Confirm-before-write dialog. Optional typed confirmation ("type REVOKE to confirm") and a required reason.
 * `onConfirm(reason)` may be async: the dialog shows a busy state and the server's error (ApiError detail) inline,
 * and closes only when it resolves.
 */
export function ConfirmModal({ open, onCancel, onConfirm, title, message, confirmLabel = "Confirm", tone = "primary",
  typedConfirm, reason, children, testId = "confirm-modal" }: {
  open: boolean;
  onCancel: () => void;
  onConfirm: (reason: string) => void | Promise<unknown>;
  title: ReactNode;
  message?: ReactNode;
  confirmLabel?: string;
  tone?: "primary" | "danger";
  /** The user must type this word exactly (e.g. "REVOKE") before the confirm button enables. */
  typedConfirm?: string;
  /** Ask for a reason (stored in the audit chain): `{label, minLength, placeholder}`. */
  reason?: { label?: string; minLength?: number; placeholder?: string };
  children?: ReactNode;
  testId?: string;
}) {
  const [typed, setTyped] = useState("");
  const [why, setWhy] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { if (open) { setTyped(""); setWhy(""); setError(null); setBusy(false); } }, [open]);
  const minLen = reason?.minLength ?? (reason ? 3 : 0);
  const typedOk = !typedConfirm || typed.trim() === typedConfirm;
  const reasonOk = !reason || why.trim().length >= minLen;
  const ready = typedOk && reasonOk && !busy;

  const submit = async () => {
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      await onConfirm(why.trim());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open={open} onClose={busy ? () => {} : onCancel} title={title} testId={testId} dismissable={!busy}
      footer={<>
        <Button onClick={onCancel} disabled={busy}>Cancel</Button>
        <Button variant={tone === "danger" ? "danger" : "primary"} onClick={submit} disabled={!ready} data-testid={`${testId}-confirm`}>
          {busy ? "Working…" : confirmLabel}
        </Button>
      </>}>
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        {message && <div className="leading-relaxed text-muted-foreground">{message}</div>}
        {children}
        {reason && (
          <label className="block space-y-1">
            <span className="text-ui-xs font-semibold">{reason.label ?? "Reason (recorded in the audit trail)"}</span>
            <textarea name="reason" value={why} onChange={(e) => setWhy(e.target.value)} rows={3} placeholder={reason.placeholder}
              data-testid={`${testId}-reason`}
              className="w-full rounded-lg border border-border bg-card/60 px-3 py-2 text-ui-sm outline-none focus:border-ring" />
            {minLen > 0 && <span className="text-ui-2xs text-muted-foreground">At least {minLen} characters ({why.trim().length}).</span>}
          </label>
        )}
        {typedConfirm && (
          <label className="block space-y-1">
            <span className="text-ui-xs font-semibold">Type <span className="font-mono text-destructive">{typedConfirm}</span> to confirm</span>
            <input name="typed-confirm" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false}
              data-testid={`${testId}-typed`} aria-label={`Type ${typedConfirm} to confirm`}
              className="w-full rounded-lg border border-border bg-card/60 px-3 py-2 font-mono text-ui-sm outline-none focus:border-ring" />
          </label>
        )}
        {error && (
          <div role="alert" className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/8 px-3 py-2 text-ui-xs text-destructive" data-testid={`${testId}-error`}>
            <AlertTriangle size={14} className="mt-px shrink-0" /> {error}
          </div>
        )}
      </form>
    </Modal>
  );
}
