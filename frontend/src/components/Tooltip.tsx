import { ReactNode, useId, useState } from "react";

/** Hover / focus tooltip. `content` can be rich; the trigger gets aria-describedby while it is open. */
export function Tooltip({ content, children, side = "top", width = 300, className = "" }: {
  content: ReactNode;
  children: ReactNode;
  side?: "top" | "bottom";
  width?: number;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <span
      className={`relative inline-flex ${className}`}
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
      onFocus={() => setOpen(true)}
      onBlur={() => setOpen(false)}
      aria-describedby={open ? id : undefined}
    >
      {children}
      {open && (
        <span
          role="tooltip"
          id={id}
          className={`absolute left-1/2 z-[1000] -translate-x-1/2 rounded-lg border border-border bg-popover p-3 text-left text-ui-xs font-normal normal-case tracking-normal text-popover-foreground shadow-2xl ${side === "top" ? "bottom-full mb-2" : "top-full mt-2"}`}
          style={{ width }}
        >
          {content}
        </span>
      )}
    </span>
  );
}
