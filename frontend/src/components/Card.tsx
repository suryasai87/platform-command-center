import { motion } from "framer-motion";
import { ReactNode } from "react";

/** Glass card with optional header row. Entrance: opacity / y 12, easeOut 0.4. */
export function Card({ title, subtitle, actions, icon, children, className = "", bodyClassName = "", delay = 0, testId, hover = false }: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  icon?: ReactNode;
  children?: ReactNode;
  className?: string;
  bodyClassName?: string;
  /** stagger index × 0.05 s */
  delay?: number;
  testId?: string;
  hover?: boolean;
}) {
  const hasHeader = title || subtitle || actions;
  return (
    <motion.section initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4, ease: "easeOut", delay: delay * 0.05 }}
      className={`glass min-w-0 rounded-xl ${hover ? "card-hover" : ""} ${className}`} data-testid={testId}>
      {hasHeader && (
        <div className="flex flex-wrap items-start justify-between gap-2 px-4 pt-3.5">
          <div className="min-w-0">
            {title && <h2 className="flex items-center gap-2 text-ui-md font-bold leading-snug">{icon && <span className="text-primary">{icon}</span>}{title}</h2>}
            {subtitle && <p className="mt-0.5 text-ui-xs leading-relaxed text-muted-foreground">{subtitle}</p>}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className={`${hasHeader ? "px-4 pb-4 pt-3" : "p-4"} ${bodyClassName}`}>{children}</div>
    </motion.section>
  );
}
