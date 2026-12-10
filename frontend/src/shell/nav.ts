import type { LucideIcon } from "lucide-react";
import {
  Activity, BadgeCheck, BellRing, ClipboardCheck, Coins, History, KeyRound, LayoutDashboard, LineChart, PiggyBank,
  PlugZap, Receipt, ScrollText, Search, ShieldAlert, ShieldCheck, Sparkles, TrendingDown, UserCog, Waypoints, Workflow,
  Wrench,
} from "lucide-react";
import type { Role } from "../lib/types";

export interface NavItem {
  path: string;
  label: string;
  icon: LucideIcon;
  /** owning track of the page (placeholders say so) */
  owner: "frontend-security" | "frontend-cost-platform";
  /** hide from the sidebar unless the user holds one of these roles (platform_admin always sees everything) */
  roles?: Role[];
  /** routes nested under this page (e.g. /security/alerts/:id) render the same page */
  nested?: boolean;
}
export interface NavSection {
  id: string;
  label: string;
  items: NavItem[];
}

/** Sidebar sections — How It Works first (house rule), then Command Center, then the domains. */
export const NAV: NavSection[] = [
  { id: "start", label: "Start", items: [
    { path: "/how-it-works", label: "How It Works", icon: Workflow, owner: "frontend-cost-platform" },
    { path: "/", label: "Command Center", icon: LayoutDashboard, owner: "frontend-cost-platform" },
  ] },
  { id: "security", label: "Security & Governance", items: [
    { path: "/security", label: "Security Overview", icon: ShieldCheck, owner: "frontend-security" },
    { path: "/security/alerts", label: "Alerts", icon: BellRing, owner: "frontend-security", nested: true },
    { path: "/security/access", label: "Access Explorer", icon: Search, owner: "frontend-security", nested: true },
    { path: "/security/privileged", label: "Privileged Access", icon: KeyRound, owner: "frontend-security", nested: true },
    { path: "/security/findings", label: "Risk Findings", icon: ShieldAlert, owner: "frontend-security", nested: true },
    { path: "/security/certifications", label: "Certifications", icon: BadgeCheck, owner: "frontend-security", nested: true },
    { path: "/security/history", label: "History & Diffs", icon: History, owner: "frontend-security", nested: true },
    { path: "/security/compliance", label: "Compliance", icon: ClipboardCheck, owner: "frontend-security", nested: true },
  ] },
  { id: "cost", label: "Cost Intelligence", items: [
    { path: "/cost", label: "Cost Overview", icon: Coins, owner: "frontend-cost-platform" },
    { path: "/cost/explorer", label: "Cost Explorer", icon: LineChart, owner: "frontend-cost-platform", nested: true },
    { path: "/cost/anomalies", label: "Anomalies", icon: Activity, owner: "frontend-cost-platform", nested: true },
    { path: "/cost/budgets", label: "Budgets & Forecast", icon: PiggyBank, owner: "frontend-cost-platform", nested: true },
    { path: "/cost/optimization", label: "Optimization", icon: TrendingDown, owner: "frontend-cost-platform", nested: true },
    { path: "/cost/chargeback", label: "Chargeback", icon: Receipt, owner: "frontend-cost-platform", nested: true },
  ] },
  { id: "operations", label: "Operations", items: [
    { path: "/remediation", label: "Remediation", icon: Wrench, owner: "frontend-security", nested: true },
    { path: "/audit", label: "Audit Trail", icon: ScrollText, owner: "frontend-security", nested: true },
    { path: "/genie", label: "Ask Genie", icon: Sparkles, owner: "frontend-cost-platform" },
  ] },
  { id: "platform", label: "Platform", items: [
    { path: "/data-model", label: "Data Model", icon: Waypoints, owner: "frontend-cost-platform" },
    { path: "/coverage", label: "Coverage", icon: PlugZap, owner: "frontend-cost-platform" },
    { path: "/admin", label: "Admin", icon: UserCog, owner: "frontend-cost-platform", roles: ["platform_admin"], nested: true },
  ] },
];

export const NAV_ITEMS: NavItem[] = NAV.flatMap((s) => s.items);
export const DEFAULT_ROUTE = "/";

export function isActive(itemPath: string, pathname: string): boolean {
  if (itemPath === "/") return pathname === "/";
  if (itemPath === "/security" || itemPath === "/cost") return pathname === itemPath;
  return pathname === itemPath || pathname.startsWith(`${itemPath}/`);
}

export function navItemFor(pathname: string): NavItem | undefined {
  return [...NAV_ITEMS].sort((a, b) => b.path.length - a.path.length).find((i) => isActive(i.path, pathname) || pathname.startsWith(`${i.path}/`));
}
