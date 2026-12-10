import { ChevronDown, ShieldCheck, UserRound } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useMe } from "../context/Me";

export const ROLE_LABEL: Record<string, string> = {
  platform_admin: "Platform admin", security_admin: "Security admin", finops_admin: "FinOps admin",
  approver: "Approver", auditor: "Auditor", viewer: "Viewer",
};

function initials(email: string, name?: string | null): string {
  const base = name && name.trim() ? name : email.split("@")[0];
  return base.split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((s) => s[0]!.toUpperCase()).join("");
}

/** Signed-in user chip → menu with email, roles, deployment mode and (for platform admins) a link to Admin. */
export function UserMenu() {
  const { me, roles, can } = useMe();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", esc); };
  }, [open]);

  if (!me) {
    return <span className="grid h-8 w-8 place-items-center rounded-full border border-border text-muted-foreground" title="Signed-in user unavailable" data-testid="user-chip"><UserRound size={15} /></span>;
  }
  const shownRoles = roles.filter((r) => r !== "viewer");
  return (
    <div className="relative" ref={ref}>
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open} aria-haspopup="menu" data-testid="user-chip"
        className="flex items-center gap-2 rounded-full border border-border bg-card/70 py-0.5 pl-0.5 pr-2 hover:bg-accent">
        <span className="grid h-7 w-7 place-items-center rounded-full bg-primary/20 text-ui-2xs font-bold text-primary">{initials(me.email, me.display_name) || <UserRound size={14} />}</span>
        <span className="hidden max-w-[160px] truncate text-ui-xs font-medium xl:inline">{me.display_name || me.email}</span>
        {me.is_platform_admin && <span className="hidden rounded bg-primary/15 px-1.5 text-ui-2xs font-bold text-primary sm:inline">admin</span>}
        <ChevronDown size={13} className="text-muted-foreground" />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 z-[60] mt-1.5 w-72 rounded-xl border border-border bg-popover p-3 shadow-2xl" data-testid="user-menu">
          <div className="text-ui-sm font-semibold">{me.display_name || me.email}</div>
          <div className="truncate font-mono text-ui-2xs text-muted-foreground">{me.email}</div>
          <div className="mt-2.5 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Roles</div>
          <div className="mt-1 flex flex-wrap gap-1" data-testid="user-roles">
            {(shownRoles.length ? shownRoles : ["viewer"]).map((r) => (
              <span key={r} className="rounded-full border border-border bg-muted px-2 py-px text-ui-2xs font-semibold" data-role={r}>{ROLE_LABEL[r] ?? r}</span>
            ))}
          </div>
          {me.admin_source && <div className="mt-1.5 text-ui-2xs text-muted-foreground">Platform admin via {me.admin_source === "granted" ? "an in-app grant" : `the deployment (${me.admin_source})`}.</div>}
          <div className="mt-2.5 space-y-1 border-t border-border pt-2.5 text-ui-2xs text-muted-foreground">
            <div>Execution mode: <span className="font-semibold text-foreground">{me.execution_mode === "dry_run" ? "dry-run everywhere" : "live on sandbox objects only"}</span></div>
            {me.kiosk && <div className="text-warning">Read-only deployment (kiosk mode).</div>}
            {!me.role_store.ok && <div className="text-warning">Role store unavailable — only bootstrap admins are recognised right now.</div>}
            <div>v{me.version}</div>
          </div>
          {can("platform_admin") && (
            <Link to="/admin" onClick={() => setOpen(false)} role="menuitem"
              className="mt-2.5 flex items-center gap-1.5 rounded-lg border border-border px-2.5 py-1.5 text-ui-xs font-semibold hover:bg-accent">
              <ShieldCheck size={13} /> Admin — roles and configuration
            </Link>
          )}
        </div>
      )}
    </div>
  );
}
