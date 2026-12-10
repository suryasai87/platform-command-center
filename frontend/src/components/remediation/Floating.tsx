import { ReactNode } from "react";
import { createPortal } from "react-dom";

/**
 * Renders children at document.body (drawers opened from inside table rows / other drawers) and keeps their clicks
 * and Enter presses from reaching the React ancestors (row click handlers). Escape still reaches the drawers.
 */
export function Floating({ children }: { children: ReactNode }) {
  const node = (
    <span onClick={(e) => e.stopPropagation()} onKeyDown={(e) => { if (e.key === "Enter") e.stopPropagation(); }}>
      {children}
    </span>
  );
  return typeof document === "undefined" ? node : createPortal(node, document.body);
}
