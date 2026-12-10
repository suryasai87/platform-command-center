// Admin — roles, monitored workspaces, policies, approval policy, SoD rules, the fast-lane watch list, notification
// channels and jobs. Platform admins edit everything; security admins edit the watch list; FinOps admins may run the
// collect job; everyone else sees a read-only notice. Every write needs a reason, shows the API's error detail and
// confirms with a toast. `?tab=<id>` deep-links a tab.
import { Bell, Building2, Eye, Lock, Scale, ShieldCheck, SlidersHorizontal, UserCog, Users, Workflow } from "lucide-react";
import { useMemo } from "react";
import { useSearchParams } from "react-router-dom";
import { Card, EmptyState, PageHeader, Skeleton, StatusChip, TabItem, Tabs } from "../../components";
import { useMe } from "../../context/Me";
import { ApprovalTab } from "./ApprovalTab";
import { ChannelsTab } from "./ChannelsTab";
import { JobsTab } from "./JobsTab";
import { PoliciesTab } from "./PoliciesTab";
import { ROLE_INFO, RolesTab } from "./RolesTab";
import { SodTab } from "./SodTab";
import { ToastProvider } from "./ui";
import { WatchlistTab } from "./WatchlistTab";
import { WorkspacesTab } from "./WorkspacesTab";

type TabId = "roles" | "workspaces" | "policies" | "approval" | "sod" | "watchlist" | "channels" | "jobs";

const ALL_TABS: (TabItem<TabId> & { who: "admin" | "sec" | "ops" })[] = [
  { id: "roles", label: "App roles", icon: <Users size={14} />, who: "admin" },
  { id: "workspaces", label: "Monitored workspaces", icon: <Building2 size={14} />, who: "admin" },
  { id: "policies", label: "Policies", icon: <SlidersHorizontal size={14} />, who: "admin" },
  { id: "approval", label: "Approval policy", icon: <ShieldCheck size={14} />, who: "admin" },
  { id: "sod", label: "SoD rules", icon: <Scale size={14} />, who: "admin" },
  { id: "watchlist", label: "Watch list", icon: <Eye size={14} />, who: "sec" },
  { id: "channels", label: "Notification channels", icon: <Bell size={14} />, who: "admin" },
  { id: "jobs", label: "Jobs", icon: <Workflow size={14} />, who: "ops" },
];

export default function Admin() {
  const { me, can, roles, loading } = useMe();
  const [params, setParams] = useSearchParams();
  const isAdmin = can("platform_admin");
  const isSec = can("security_admin");
  const isFin = can("finops_admin");
  const kiosk = !!me?.kiosk;

  const tabs = useMemo(() => ALL_TABS.filter((t) => isAdmin || (t.who === "sec" && isSec) || (t.who === "ops" && (isSec || isFin))), [isAdmin, isSec, isFin]);
  const requested = params.get("tab") as TabId | null;
  const tab: TabId | undefined = tabs.find((t) => t.id === requested)?.id ?? tabs[0]?.id;
  const select = (id: TabId) => setParams((p) => { const n = new URLSearchParams(p); n.set("tab", id); return n; }, { replace: true });

  const header = (
    <PageHeader title="Admin" icon={<UserCog size={18} />}
      subtitle="Roles, monitored workspaces, policies, approval rules, SoD rules, the fast-lane watch list, notification channels and jobs. Every change needs a reason and lands in the audit trail."
      actions={me ? <StatusChip status={isAdmin ? "platform_admin" : "read_only"} tone={isAdmin ? "primary" : "neutral"} label={isAdmin ? `${ROLE_INFO.platform_admin.label}${me.admin_source ? ` · ${me.admin_source}` : ""}` : "Read-only"} /> : null} />
  );

  if (loading && !me) {
    return <div className="space-y-4">{header}<Skeleton className="h-10 w-full" /><Skeleton className="h-64 w-full rounded-xl" /></div>;
  }

  if (!tab) {
    return (
      <div className="space-y-4" data-testid="admin-page">
        {header}
        <Card testId="admin-readonly">
          <EmptyState icon={<Lock size={24} />} title="Admin is for platform admins"
            message={<>You are signed in as <span className="font-mono">{me?.email ?? "an unknown user"}</span> with {roles.length ? roles.map((r) => ROLE_INFO[r]?.label ?? r).join(", ") : "no app roles"}.
              Ask a platform admin to grant you a role — everything else in the app stays readable.</>} />
        </Card>
      </div>
    );
  }

  return (
    <ToastProvider>
      <div className="space-y-4" data-testid="admin-page">
        {header}
        {!isAdmin && (
          <div className="rounded-lg border border-border bg-card/60 px-3 py-2 text-ui-xs text-muted-foreground" data-testid="admin-partial-notice">
            Showing the tabs your role can use. Roles, policies, approval and SoD rules, workspaces and channels need a platform admin.
          </div>
        )}
        {kiosk && (
          <div className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-ui-xs text-warning" role="status">
            This deployment is read-only (kiosk mode): changes are refused and nothing is saved.
          </div>
        )}
        {me?.role_store && me.role_store.ok === false && (
          <div className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-ui-xs text-warning" role="status">
            The role store is unavailable{me.role_store.error ? ` (${me.role_store.error})` : ""}: only deployment admins are recognised until it is back.
          </div>
        )}
        <Tabs<TabId> tabs={tabs} value={tab} onChange={select} label="Admin sections" testId="admin-tabs">
          {tab === "roles" && <RolesTab canEdit={isAdmin} />}
          {tab === "workspaces" && <WorkspacesTab canEdit={isAdmin} />}
          {tab === "policies" && <PoliciesTab canEdit={isAdmin} />}
          {tab === "approval" && <ApprovalTab canEdit={isAdmin} />}
          {tab === "sod" && <SodTab canEdit={isAdmin} />}
          {tab === "watchlist" && <WatchlistTab canEdit={isAdmin || isSec} />}
          {tab === "channels" && <ChannelsTab canEdit={isAdmin} />}
          {tab === "jobs" && <JobsTab canRunCollect={isAdmin || isFin} canRunAudit={isAdmin} />}
        </Tabs>
      </div>
    </ToastProvider>
  );
}
