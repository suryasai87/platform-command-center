// App roles: who holds which in-app role and why. Admins grant a role to ANY email (the picker searches users seen in
// the app + workspace SCIM, debounced 300 ms; an email that is not a workspace user yet is allowed with a hint), with a
// required reason; revoking also needs a reason. The server guards bootstrap admins and the last platform admin (409).
import { ShieldPlus, UserMinus, UserRoundSearch } from "lucide-react";
import { FormEvent, useEffect, useId, useMemo, useState } from "react";
import { Button, Card, Column, ConfirmModal, DataTable, ErrorState, StatusChip, Tooltip } from "../../components";
import { useMe } from "../../context/Me";
import { useApi } from "../../hooks/useApi";
import { useDebounced } from "../../hooks/useDebounced";
import { ApiError, del, post, withQuery } from "../../lib/api";
import { ago, dateTime } from "../../lib/format";
import type { Role } from "../../lib/types";
import { AnySourcePill, itemsOf, unwrapLive } from "./shared";
import { Field, isEmail, Select, TextArea, useToast, WriteError, writeErrorText } from "./ui";

export interface RoleGrant {
  email: string;
  role: Role | string;
  source: "bootstrap" | "granted" | "deployer" | string;
  granted_by: string | null;
  granted_at: string | null;
  reason: string | null;
  removable?: boolean;
}
export interface UserHit { email: string; display_name: string | null; source: "seen" | "scim" | string; is_workspace_user: boolean | null }

export const ROLE_INFO: Record<string, { label: string; what: string }> = {
  platform_admin: { label: "Platform admin", what: "everything, including roles, policies and job runs" },
  security_admin: { label: "Security admin", what: "security findings, alerts, watch list and security remediation" },
  finops_admin: { label: "FinOps admin", what: "budgets, mappings, cost remediation; may run the collect job" },
  approver: { label: "Approver", what: "approves or rejects remediation requests" },
  auditor: { label: "Auditor", what: "reads and exports the full audit trail" },
  viewer: { label: "Viewer", what: "read-only (every signed-in user)" },
};
const GRANTABLE: Role[] = ["platform_admin", "security_admin", "finops_admin", "approver", "auditor"];

function sourceText(g: RoleGrant): string {
  if (g.source === "deployer") return "Deployer (automatic)";
  if (g.source === "bootstrap") return "Bootstrap (deployment setting)";
  return g.granted_by ? `Granted by ${g.granted_by}` : "Granted";
}

/** Search-as-you-type user picker: any email is accepted; results come from GET /api/admin/users?q= (debounced). */
export function UserPicker({ value, onChange, delay = 300 }: { value: string; onChange: (email: string, hit: UserHit | null) => void; delay?: number }) {
  const [query, setQuery] = useState(value);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const [picked, setPicked] = useState<UserHit | null>(null);
  const debounced = useDebounced(query.trim(), delay);
  const listId = useId();
  const search = useApi<unknown>(debounced.length >= 2 ? withQuery("/admin/users", { q: debounced, limit: 8 }) : null);
  const hits = useMemo(() => itemsOf<UserHit>(search.data).filter((h) => h && typeof h.email === "string").slice(0, 8), [search.data]);
  useEffect(() => { setQuery(value); }, [value]);

  const choose = (h: UserHit) => {
    setQuery(h.email);
    setPicked(h);
    setOpen(false);
    onChange(h.email, h);
  };
  const typed = query.trim().toLowerCase();
  const exact = hits.find((h) => h.email.toLowerCase() === typed) ?? (picked && picked.email.toLowerCase() === typed ? picked : null);
  const notWorkspaceUser = isEmail(typed) && !search.loading && debounced === query.trim() && (exact ? exact.is_workspace_user === false : true);

  return (
    <div className="relative">
      <div className="relative">
        <UserRoundSearch size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
        <input role="combobox" aria-expanded={open && hits.length > 0} aria-controls={listId} aria-autocomplete="list" aria-label="User email"
          name="email" autoComplete="off" spellCheck={false} placeholder="name@example.com — search by name or email" value={query} data-testid="user-picker"
          onChange={(e) => { setQuery(e.target.value); setPicked(null); setOpen(true); setActive(-1); onChange(e.target.value.trim(), null); }}
          onFocus={() => setOpen(true)} onBlur={() => setTimeout(() => setOpen(false), 120)}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") { e.preventDefault(); setOpen(true); setActive((a) => Math.min(hits.length - 1, a + 1)); }
            if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(0, a - 1)); }
            if (e.key === "Enter" && open && active >= 0 && hits[active]) { e.preventDefault(); choose(hits[active]); }
            if (e.key === "Escape") setOpen(false);
          }}
          className="w-full rounded-lg border border-border bg-card/60 py-2 pl-8 pr-3 text-ui-sm outline-none focus:border-ring" />
      </div>
      {open && hits.length > 0 && (
        <ul id={listId} role="listbox" data-testid="user-picker-results"
          className="absolute z-30 mt-1 max-h-64 w-full overflow-y-auto rounded-lg border border-border bg-popover py-1 shadow-2xl">
          {hits.map((h, i) => (
            <li key={h.email} role="option" aria-selected={i === active} onMouseDown={(e) => { e.preventDefault(); choose(h); }}
              className={`flex cursor-pointer items-center justify-between gap-2 px-3 py-1.5 text-ui-sm ${i === active ? "bg-accent" : "hover:bg-accent"}`}>
              <span className="min-w-0">
                <span className="block truncate font-semibold">{h.display_name || h.email}</span>
                <span className="block truncate font-mono text-ui-2xs text-muted-foreground">{h.email}</span>
              </span>
              <span className="shrink-0 text-ui-2xs text-muted-foreground">{h.is_workspace_user === false ? "not a workspace user" : h.source === "scim" ? "workspace" : "seen in app"}</span>
            </li>
          ))}
        </ul>
      )}
      <div className="mt-1 min-h-[16px] text-ui-2xs">
        {search.error ? <span className="text-muted-foreground" data-testid="user-picker-unavailable">User search is unavailable — type the full email.</span>
          : notWorkspaceUser ? <span className="text-warning" data-testid="not-workspace-user">Not a workspace user yet — the role takes effect when they first sign in.</span>
          : search.loading && debounced.length >= 2 ? <span className="text-muted-foreground">Searching…</span> : null}
      </div>
    </div>
  );
}

export function RolesTab({ canEdit }: { canEdit: boolean }) {
  const res = useApi<unknown>("/admin/roles");
  const { me, refresh: refreshMe } = useMe();
  const toast = useToast();
  const rows = useMemo(() => itemsOf<RoleGrant>(res.data), [res.data]);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role | "">("");
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [revoke, setRevoke] = useState<RoleGrant | null>(null);

  const emailOk = isEmail(email);
  const reasonOk = reason.trim().length >= 3;
  const duplicate = rows.some((r) => r.email.toLowerCase() === email.trim().toLowerCase() && r.role === role);

  const grant = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    setError(null);
    if (!emailOk || !role || !reasonOk) return;
    setBusy(true);
    try {
      await post("/admin/roles", { email: email.trim().toLowerCase(), role, reason: reason.trim() });
      toast.push({ tone: "success", text: `Granted ${ROLE_INFO[role]?.label ?? role} to ${email.trim().toLowerCase()}.` });
      if (me && me.email.toLowerCase() === email.trim().toLowerCase()) refreshMe();
      setEmail(""); setRole(""); setReason(""); setTouched(false);
      res.refresh();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const columns: Column<RoleGrant>[] = [
    { key: "email", header: "User", sortable: true, mono: true, render: (r) => <span className="font-mono text-ui-xs">{r.email}</span> },
    { key: "role", header: "Role", sortable: true, sortValue: (r) => { const i = GRANTABLE.indexOf(r.role as Role); return i < 0 ? 99 : i; }, render: (r) => <StatusChip status={r.role} tone={r.role === "platform_admin" ? "primary" : "info"} label={ROLE_INFO[r.role]?.label ?? r.role} /> },
    { key: "source", header: "Source", sortable: true, filterValue: sourceText, render: (r) => <span className="text-ui-xs">{sourceText(r)}</span> },
    { key: "granted_at", header: "Since", sortable: true, render: (r) => r.granted_at ? <span title={dateTime(r.granted_at)}>{ago(r.granted_at)}</span> : <span className="text-muted-foreground">—</span> },
    { key: "reason", header: "Reason", render: (r) => <span className="block max-w-xs text-ui-xs text-muted-foreground">{r.reason || "—"}</span> },
    { key: "actions", header: "", align: "right", required: true, render: (r) => {
      const locked = r.removable === false || r.source === "bootstrap" || r.source === "deployer";
      if (!canEdit) return null;
      return locked ? (
        <Tooltip width={260} content="Set by the deployment (PCC_PLATFORM_ADMINS); change it in the bundle, not in the app.">
          <span tabIndex={0} className="text-ui-2xs text-muted-foreground">locked</span>
        </Tooltip>
      ) : (
        <Button size="sm" variant="ghost" icon={<UserMinus size={13} />} onClick={() => setRevoke(r)} data-testid={`revoke-${r.email}-${r.role}`}>Revoke</Button>
      );
    } },
  ];

  return (
    <div className="space-y-4" data-testid="roles-tab">
      {canEdit && (
        <Card title="Grant a role" icon={<ShieldPlus size={15} />} subtitle="Any email can be granted a role; the change and its reason are recorded in the audit trail.">
          <form onSubmit={grant} className="grid gap-3 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]" data-testid="grant-form" noValidate>
            <Field label="User" error={touched && !emailOk ? "Enter a full email address." : undefined}>
              {() => <UserPicker value={email} onChange={(v) => setEmail(v)} />}
            </Field>
            <Field label="Role" error={touched && !role ? "Choose a role." : undefined} hint={role ? ROLE_INFO[role]?.what : "Viewer is the default for every signed-in user."}>
              {(id) => (
                <Select id={id} name="role" value={role} onChange={(e) => setRole(e.target.value as Role)} data-testid="role-select">
                  <option value="">Choose a role…</option>
                  {GRANTABLE.map((r) => <option key={r} value={r}>{ROLE_INFO[r].label}</option>)}
                </Select>
              )}
            </Field>
            <Field className="lg:col-span-2" label="Reason (required — stored in the audit trail)" error={touched && !reasonOk ? "A reason is required (at least 3 characters)." : undefined}>
              {(id) => <TextArea id={id} name="reason" rows={2} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. joins the security on-call rota (ticket SEC-1234)" data-testid="grant-reason" />}
            </Field>
            <div className="flex flex-wrap items-center gap-2 lg:col-span-2">
              <Button type="submit" variant="primary" disabled={busy} data-testid="grant-submit">{busy ? "Granting…" : "Grant role"}</Button>
              {duplicate && <span className="text-ui-xs text-warning">This user already holds that role.</span>}
            </div>
            {error ? <div className="lg:col-span-2"><WriteError error={error} onDismiss={() => setError(null)} testId="grant-error" /></div> : null}
          </form>
        </Card>
      )}

      <Card title="Who holds which role" subtitle="Effective roles = deployment admins ∪ active grants; everyone else signed in is a viewer."
        actions={<AnySourcePill meta={res} live={unwrapLive(res.data).meta} />}>
        {res.error && !res.data ? <ErrorState compact error={res.error} title="Roles could not load" onRetry={res.refresh} /> : (
          <DataTable columns={columns} rows={rows} rowKey={(r) => `${r.email}|${r.role}`} loading={res.loading} exportName="app-roles"
            initialSort={{ key: "role", dir: "asc" }} filterPlaceholder="Filter users, roles, sources…" />
        )}
      </Card>

      <ConfirmModal open={!!revoke} onCancel={() => setRevoke(null)} tone="danger" confirmLabel="Revoke role" testId="revoke-modal"
        title={revoke ? `Revoke ${ROLE_INFO[revoke.role]?.label ?? revoke.role} from ${revoke.email}?` : ""}
        message="They keep viewer access. The revocation and its reason are recorded in the audit trail."
        reason={{ minLength: 3, placeholder: "Why is this role being removed?" }}
        onConfirm={async (why) => {
          if (!revoke) return;
          try {
            await del("/admin/roles", { email: revoke.email, role: revoke.role, reason: why });
          } catch (err) {
            throw new Error(err instanceof ApiError ? writeErrorText(err) : String(err));
          }
          toast.push({ tone: "success", text: `Revoked ${ROLE_INFO[revoke.role]?.label ?? revoke.role} from ${revoke.email}.` });
          if (me && me.email.toLowerCase() === revoke.email.toLowerCase()) refreshMe();
          setRevoke(null);
          res.refresh();
        }} />
    </div>
  );
}
