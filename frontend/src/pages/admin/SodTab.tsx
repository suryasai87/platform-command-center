// Segregation-of-duties rules (pcc.sod_rule): two capabilities nobody should hold together. The app evaluates them
// against principal_capabilities on every read. Add / edit with capability pickers; every change needs a reason.
import { Pencil, Plus, Scale } from "lucide-react";
import { FormEvent, useEffect, useMemo, useState } from "react";
import { Button, Card, Column, DataTable, ErrorState, Modal, SeverityBadge } from "../../components";
import { useApi } from "../../hooks/useApi";
import { post, put } from "../../lib/api";
import type { Severity } from "../../lib/types";
import { AnySourcePill, itemsOf, unwrapLive } from "./shared";
import { Field, Select, Switch, TextArea, TextInput, useToast, WriteError } from "./ui";

export interface SodRule { rule_id: string; name: string; capability_a: string; capability_b: string; severity: Severity | string; enabled: boolean; description: string | null; version?: number }

/** principal_capabilities.capability values (contracts/data_contract.md). */
export const CAPABILITIES: { value: string; what: string }[] = [
  { value: "WORKSPACE_ADMIN", what: "member of the workspace admins group" },
  { value: "METASTORE_ADMIN", what: "metastore owner or member of it" },
  { value: "ACCOUNT_ADMIN", what: "account admin (needs account APIs; often unknown)" },
  { value: "CATALOG_OWNER", what: "owns a catalog" },
  { value: "GRANT_MANAGER", what: "MANAGE or OWNER anywhere — can grant access" },
  { value: "SECRET_MANAGER", what: "MANAGE on a secret scope" },
  { value: "JOB_MANAGER", what: "CAN_MANAGE on any job" },
  { value: "COMPUTE_CREATOR", what: "allow-cluster-create entitlement" },
  { value: "BILLING_READER", what: "SELECT on system.billing" },
  { value: "AUDIT_READER", what: "SELECT on system.access" },
  { value: "TOKEN_CREATOR", what: "may create personal access tokens" },
  { value: "EXTERNAL_DATA_ADMIN", what: "CREATE_EXTERNAL_LOCATION / CREATE_STORAGE_CREDENTIAL" },
  { value: "PROD_DATA_WRITER", what: "MODIFY on a production catalog" },
];
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

type Draft = { name: string; capability_a: string; capability_b: string; severity: string; enabled: boolean; description: string; reason: string };
const EMPTY: Draft = { name: "", capability_a: "", capability_b: "", severity: "high", enabled: true, description: "", reason: "" };

function RuleModal({ rule, open, onClose, onSaved }: { rule: SodRule | null; open: boolean; onClose: () => void; onSaved: () => void }) {
  const toast = useToast();
  const [d, setD] = useState<Draft>(EMPTY);
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!open) return;
    setD(rule ? { name: rule.name, capability_a: rule.capability_a, capability_b: rule.capability_b, severity: String(rule.severity), enabled: rule.enabled !== false,
      description: rule.description ?? "", reason: "" } : EMPTY);
    setTouched(false); setError(null); setBusy(false);
  }, [open, rule]);
  const problems = {
    name: !d.name.trim() ? "Name the rule." : null,
    a: !d.capability_a ? "Pick a capability." : null,
    b: !d.capability_b ? "Pick a capability." : d.capability_a === d.capability_b ? "The two capabilities must differ." : null,
    reason: d.reason.trim().length < 3 ? "A reason is required (audited)." : null,
  };
  const ok = !Object.values(problems).some(Boolean);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (!ok) return;
    setBusy(true);
    setError(null);
    const body = { name: d.name.trim(), capability_a: d.capability_a, capability_b: d.capability_b, severity: d.severity, enabled: d.enabled,
      description: d.description.trim() || null, reason: d.reason.trim() };
    try {
      if (rule) await put(`/admin/sod-rules/${encodeURIComponent(rule.rule_id)}`, { ...body, version: rule.version });
      else await post("/admin/sod-rules", body);
      toast.push({ tone: "success", text: rule ? `SoD rule “${body.name}” saved.` : `SoD rule “${body.name}” added.` });
      onSaved();
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  const capSelect = (id: string, value: string, onChange: (v: string) => void, label: string) => (
    <Select id={id} value={value} onChange={(e) => onChange(e.target.value)} aria-label={label}>
      <option value="">Choose…</option>
      {CAPABILITIES.map((c) => <option key={c.value} value={c.value}>{c.value}</option>)}
    </Select>
  );
  return (
    <Modal open={open} onClose={busy ? () => {} : onClose} width={620} testId="sod-modal" title={rule ? `Edit SoD rule ${rule.rule_id}` : "Add a segregation-of-duties rule"}
      footer={<><Button onClick={onClose} disabled={busy}>Cancel</Button><Button variant="primary" type="submit" form="sod-form" disabled={busy} data-testid="sod-submit">{busy ? "Saving…" : rule ? "Save rule" : "Add rule"}</Button></>}>
      <form id="sod-form" onSubmit={submit} className="grid gap-3 sm:grid-cols-2" noValidate>
        <Field className="sm:col-span-2" label="Name" error={touched ? problems.name : undefined}>
          {(id) => <TextInput id={id} value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} placeholder="Grant manager who can also read the audit log" />}
        </Field>
        <Field label="Capability A" error={touched ? problems.a : undefined} hint={CAPABILITIES.find((c) => c.value === d.capability_a)?.what}>
          {(id) => capSelect(id, d.capability_a, (v) => setD({ ...d, capability_a: v }), "Capability A")}
        </Field>
        <Field label="Capability B" error={touched ? problems.b : undefined} hint={CAPABILITIES.find((c) => c.value === d.capability_b)?.what}>
          {(id) => capSelect(id, d.capability_b, (v) => setD({ ...d, capability_b: v }), "Capability B")}
        </Field>
        <Field label="Severity">
          {(id) => <Select id={id} value={d.severity} onChange={(e) => setD({ ...d, severity: e.target.value })}>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</Select>}
        </Field>
        <div className="flex items-end pb-2"><Switch checked={d.enabled} onChange={(v) => setD({ ...d, enabled: v })} label="Rule enabled" /><span className="ml-2 text-ui-xs">Enabled</span></div>
        <Field className="sm:col-span-2" label="Why the combination is risky (optional)">
          {(id) => <TextArea id={id} rows={2} value={d.description} onChange={(e) => setD({ ...d, description: e.target.value })} />}
        </Field>
        <Field className="sm:col-span-2" label="Reason for this change (required, audited)" error={touched ? problems.reason : undefined}>
          {(id) => <TextInput id={id} value={d.reason} onChange={(e) => setD({ ...d, reason: e.target.value })} data-testid="sod-reason" />}
        </Field>
        {error ? <div className="sm:col-span-2"><WriteError error={error} onDismiss={() => setError(null)} testId="sod-error" /></div> : null}
      </form>
    </Modal>
  );
}

export function SodTab({ canEdit }: { canEdit: boolean }) {
  const res = useApi<unknown>("/admin/sod-rules");
  const rows = useMemo(() => itemsOf<SodRule>(res.data), [res.data]);
  const [edit, setEdit] = useState<{ rule: SodRule | null } | null>(null);
  const columns: Column<SodRule>[] = [
    { key: "name", header: "Rule", sortable: true, render: (r) => <span className="block min-w-[12rem]"><span className="font-semibold">{r.name}</span><span className="block font-mono text-ui-2xs text-muted-foreground">{r.rule_id}</span></span> },
    { key: "pair", header: "Capabilities", filterValue: (r) => `${r.capability_a} ${r.capability_b}`, render: (r) => (
      <span className="font-mono text-ui-2xs"><span className="rounded bg-muted px-1.5 py-px">{r.capability_a}</span> × <span className="rounded bg-muted px-1.5 py-px">{r.capability_b}</span></span>
    ) },
    { key: "severity", header: "Severity", sortable: true, render: (r) => <SeverityBadge severity={r.severity as Severity} /> },
    { key: "enabled", header: "Enabled", render: (r) => <span className={r.enabled === false ? "text-muted-foreground" : "text-success"}>{r.enabled === false ? "off" : "on"}</span> },
    { key: "description", header: "Why", render: (r) => <span className="block max-w-sm text-ui-xs text-muted-foreground">{r.description || "—"}</span> },
    { key: "actions", header: "", align: "right", required: true, render: (r) => canEdit ? <Button size="sm" variant="ghost" icon={<Pencil size={12} />} onClick={() => setEdit({ rule: r })}>Edit</Button> : null },
  ];
  return (
    <Card title="Segregation-of-duties rules" icon={<Scale size={15} />} testId="sod-tab"
      subtitle="Each rule flags anyone holding both capabilities; results appear under Risk Findings (SOD_VIOLATION)."
      actions={<><AnySourcePill meta={res} live={unwrapLive(res.data).meta} />{canEdit ? <Button size="sm" variant="primary" icon={<Plus size={13} />} onClick={() => setEdit({ rule: null })} data-testid="sod-add">Add rule</Button> : null}</>}>
      {res.error && !res.data ? <ErrorState compact error={res.error} title="SoD rules could not load" onRetry={res.refresh} /> : (
        <DataTable columns={columns} rows={rows} rowKey={(r) => r.rule_id} loading={res.loading} exportName="sod-rules" />
      )}
      <RuleModal open={!!edit} rule={edit?.rule ?? null} onClose={() => setEdit(null)} onSaved={res.refresh} />
    </Card>
  );
}
