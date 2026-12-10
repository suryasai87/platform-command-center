import { AnimatePresence, motion } from "framer-motion";
import { X } from "lucide-react";
import { ReactNode, useEffect, useId, useRef } from "react";

/** Right-side drawer (framer-motion slide-in). Escape / overlay click / ✕ close it; focus moves into the panel. */
export function Drawer({ open, onClose, title, subtitle, children, footer, width = 560, testId = "drawer" }: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  /** px (max 100vw) */
  width?: number;
  testId?: string;
}) {
  const id = useId();
  const panel = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    document.addEventListener("keydown", onKey);
    panel.current?.focus();
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-[900]">
          <motion.div className="absolute inset-0 bg-black/50" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
            transition={{ duration: 0.2 }} onClick={onClose} aria-hidden="true" data-testid={`${testId}-overlay`} />
          <motion.div ref={panel} role="dialog" aria-modal="true" aria-labelledby={`${id}-title`} tabIndex={-1} data-testid={testId}
            initial={{ x: "100%" }} animate={{ x: 0 }} exit={{ x: "100%" }} transition={{ type: "spring", stiffness: 260, damping: 32 }}
            className="absolute right-0 top-0 flex h-full max-w-[100vw] flex-col border-l border-border bg-popover text-popover-foreground shadow-2xl outline-none focus:outline-none focus-visible:outline-none focus-visible:ring-0"
            style={{ width }}>
            <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
              <div className="min-w-0">
                <h2 id={`${id}-title`} className="text-ui-lg font-bold leading-snug">{title}</h2>
                {subtitle && <div className="mt-0.5 text-ui-xs text-muted-foreground">{subtitle}</div>}
              </div>
              <button type="button" onClick={onClose} aria-label="Close" className="rounded-md p-1 text-muted-foreground hover:bg-accent hover:text-foreground"><X size={17} /></button>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
            {footer && <div className="flex flex-wrap items-center justify-end gap-2 border-t border-border px-5 py-3">{footer}</div>}
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
