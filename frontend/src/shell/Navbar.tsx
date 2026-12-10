import { FlaskConical, Lock, Menu, Moon, Sun } from "lucide-react";
import { Link } from "react-router-dom";
import { useMe } from "../context/Me";
import { useTheme } from "../context/Theme";
import { AlertsBell } from "./AlertsBell";
import { GlobalSearch } from "./GlobalSearch";
import { LogoMark } from "./Logo";
import { UserMenu } from "./UserMenu";

/** Fixed top bar: brand, global search, execution-mode chip, alerts bell, theme toggle, user menu. */
export function Navbar({ onMenu }: { onMenu: () => void }) {
  const { theme, toggle } = useTheme();
  const { me } = useMe();
  return (
    <header className="fixed inset-x-0 top-0 z-30 flex h-14 items-center gap-3 border-b border-border bg-background/85 px-3 backdrop-blur-md md:px-4" data-testid="navbar">
      <button type="button" onClick={onMenu} className="rounded-md p-1.5 hover:bg-accent md:hidden" aria-label="Open navigation"><Menu size={18} /></button>
      <Link to="/" className="flex min-w-0 shrink-0 items-center gap-2.5" aria-label="Platform Command Center — Command Center">
        <LogoMark />
        <span className="hidden truncate text-ui-md font-extrabold tracking-tight lg:inline">Platform Command Center</span>
      </Link>
      <div className="flex min-w-0 flex-1 justify-center px-2">
        <GlobalSearch />
      </div>
      <div className="flex shrink-0 items-center gap-2">
        {me?.kiosk ? (
          <span className="hidden items-center gap-1 whitespace-nowrap rounded-full border border-warning/40 bg-warning/10 px-2.5 py-0.5 text-ui-2xs font-bold text-warning md:inline-flex"
            title="PCC_ALLOW_MUTATIONS=false — every write is refused" data-testid="mode-chip"><Lock size={11} /> Read-only</span>
        ) : me ? (
          <span className="hidden items-center gap-1 whitespace-nowrap rounded-full border border-violet/40 bg-violet/10 px-2.5 py-0.5 text-ui-2xs font-bold text-violet md:inline-flex"
            title={me.execution_mode === "dry_run" ? "Every remediation is a recorded dry-run — no platform change is made" :
              "Remediation runs LIVE only on sandbox ledger objects; everything else is a recorded dry-run"} data-testid="mode-chip">
            <FlaskConical size={11} /> {me.execution_mode === "dry_run" ? "Dry-run only" : "Live: sandbox only"}
          </span>
        ) : null}
        <AlertsBell />
        <button type="button" onClick={toggle} className="grid h-8 w-8 place-items-center rounded-lg border border-border hover:bg-accent"
          aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"} data-testid="theme-toggle">
          {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
        </button>
        <UserMenu />
      </div>
    </header>
  );
}
