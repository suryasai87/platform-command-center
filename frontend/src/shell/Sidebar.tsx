import { ChevronsLeft, ChevronsRight, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { useMe } from "../context/Me";
import { isActive, NAV } from "./nav";

export const SIDEBAR_KEY = "pcc-sidebar-collapsed";

function readCollapsed(): boolean {
  try { return localStorage.getItem(SIDEBAR_KEY) === "true"; } catch { return false; }
}

/** Collapsible (persisted) sidebar; on < md it is an overlay drawer. Role-gated items hide for users without the role. */
export function Sidebar({ mobileOpen, onClose }: { mobileOpen: boolean; onClose: () => void }) {
  const { pathname } = useLocation();
  const { me, can } = useMe();
  const [collapsed, setCollapsed] = useState(readCollapsed);
  useEffect(() => {
    try { localStorage.setItem(SIDEBAR_KEY, String(collapsed)); } catch { /* private mode */ }
  }, [collapsed]);
  const narrow = collapsed && !mobileOpen;

  return (
    <>
      {mobileOpen && <div className="fixed inset-0 z-40 bg-black/55 md:hidden" onClick={onClose} aria-hidden="true" />}
      <aside aria-label="Main navigation" data-testid="sidebar" data-collapsed={narrow ? "true" : "false"}
        className={`fixed bottom-0 left-0 top-14 z-50 flex shrink-0 flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground transition-[width,transform] duration-300 md:static md:z-auto md:translate-x-0
          ${narrow ? "md:w-[60px]" : "md:w-[244px]"} w-[260px] ${mobileOpen ? "translate-x-0" : "-translate-x-full"}`}>
        <div className="flex items-center justify-between px-3 pt-2 md:hidden">
          <span className="text-ui-xs font-bold uppercase tracking-widest text-muted-foreground">Navigate</span>
          <button type="button" onClick={onClose} className="rounded p-1 hover:bg-sidebar-border" aria-label="Close navigation"><X size={16} /></button>
        </div>
        <nav className="flex-1 space-y-3 overflow-y-auto px-2 py-3">
          {NAV.map((sec) => {
            // while /api/me is unknown show everything (the page itself enforces roles)
            const items = sec.items.filter((i) => !i.roles || !me || can(...i.roles));
            if (!items.length) return null;
            return (
              <div key={sec.id} data-testid={`nav-section-${sec.id}`}>
                {!narrow ? (
                  <h3 className="mb-1 px-2.5 text-[10.5px] font-extrabold uppercase tracking-[0.16em] text-sidebar-foreground/50">{sec.label}</h3>
                ) : <div className="mx-3 mb-1 border-t border-sidebar-border" />}
                <div className="space-y-0.5">
                  {items.map(({ path, label, icon: Icon }) => {
                    const on = isActive(path, pathname);
                    return (
                      <Link key={path} to={path} onClick={onClose} title={narrow ? label : undefined} aria-current={on ? "page" : undefined}
                        data-testid={`nav-${path === "/" ? "home" : path.slice(1).replace(/\//g, "-")}`}
                        className={`group relative flex items-center gap-2.5 rounded-lg px-2.5 py-[7px] text-ui-sm font-medium transition
                          ${on ? "bg-primary/14 text-foreground" : "text-sidebar-foreground/85 hover:bg-sidebar-border/70 hover:text-foreground"} ${narrow ? "justify-center" : ""}`}>
                        {on && <span className="absolute inset-y-1.5 left-0 w-[3px] rounded-r bg-primary" />}
                        <Icon size={16} className={`shrink-0 ${on ? "text-primary" : ""}`} />
                        {!narrow && <span className="truncate">{label}</span>}
                      </Link>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </nav>
        <button type="button" onClick={() => setCollapsed((c) => !c)} data-testid="sidebar-collapse"
          className="hidden items-center justify-center gap-2 border-t border-sidebar-border p-2.5 text-ui-xs text-muted-foreground hover:bg-sidebar-border/70 hover:text-foreground md:flex"
          aria-label={narrow ? "Expand sidebar" : "Collapse sidebar"}>
          {narrow ? <ChevronsRight size={16} /> : <><ChevronsLeft size={16} /> Collapse</>}
        </button>
      </aside>
    </>
  );
}
