import { motion } from "framer-motion";
import { ReactNode } from "react";
import { SourceMeta, SourcePill } from "./SourcePill";

/** Every page starts with this: title, one line on why it matters, the source pill and an actions slot. */
export function PageHeader({ title, subtitle, meta, actions, icon, eyebrow, children }: {
  title: string;
  /** One line: why this page matters. */
  subtitle?: ReactNode;
  /** Where the data came from (pass the useApi() result of the page's main read). */
  meta?: SourceMeta | null;
  actions?: ReactNode;
  icon?: ReactNode;
  eyebrow?: string;
  children?: ReactNode;
}) {
  return (
    <motion.header initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4, ease: "easeOut" }}
      className="mb-5 flex flex-wrap items-start justify-between gap-3" data-testid="page-header">
      <div className="min-w-[min(100%,22rem)] flex-1">
        {eyebrow && <div className="mb-1 text-ui-2xs font-bold uppercase tracking-[0.16em] text-primary">{eyebrow}</div>}
        <div className="flex items-center gap-2.5">
          {icon && <span className="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-primary/12 text-primary">{icon}</span>}
          <h1 className="text-ui-2xl font-extrabold leading-tight tracking-tight">{title}</h1>
        </div>
        {subtitle && <p className="mt-1.5 max-w-4xl text-ui-base leading-relaxed text-muted-foreground">{subtitle}</p>}
        {children}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {meta && <SourcePill {...meta} />}
        {actions}
      </div>
    </motion.header>
  );
}
