// Notification channels (pcc.notification_channel): in-app alerts are always on; email and Slack are "integration
// required" until a target and a secret reference are configured. The secret itself never passes through the UI —
// only a reference to a Databricks secret (scope/key).
import { Bell, Mail, MessageSquare, Plus } from "lucide-react";
import { FormEvent, ReactNode, useMemo, useState } from "react";
import { Button, Card, ErrorState, NotAvailable, SkeletonCard, StatusChip } from "../../components";
import { useApi } from "../../hooks/useApi";
import { put, post } from "../../lib/api";
import { AnySourcePill, itemsOf, unwrapLive } from "./shared";
import { Field, Select, Switch, TextInput, useToast, WriteError } from "./ui";

interface Channel { channel_id: string; kind: "in_app" | "email" | "slack_webhook" | string; target: string | null; enabled: boolean | null; secret_ref: string | null; created_by: string | null }

const KIND: Record<string, { title: string; icon: ReactNode; integration: string; targetLabel: string; placeholder: string; secretHint: string }> = {
  email: { title: "Email", icon: <Mail size={15} />, integration: "SMTP relay — a target address and a secret reference to its credentials",
    targetLabel: "Recipient address", placeholder: "platform-alerts@example.com", secretHint: "scope/key of the SMTP relay credentials" },
  slack_webhook: { title: "Slack", icon: <MessageSquare size={15} />, integration: "Slack incoming webhook — a channel label and a secret reference to the webhook URL",
    targetLabel: "Channel (label)", placeholder: "#platform-alerts", secretHint: "scope/key holding the webhook URL" },
};

const configured = (c: Channel) => !!(c.target && c.secret_ref);

export function ChannelsTab({ canEdit }: { canEdit: boolean }) {
  const res = useApi<unknown>("/admin/notification-channels");
  const rows = useMemo(() => itemsOf<Channel>(res.data), [res.data]);
  const toast = useToast();
  const [kind, setKind] = useState<"email" | "slack_webhook">("email");
  const [target, setTarget] = useState("");
  const [secret, setSecret] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [toggleError, setToggleError] = useState<unknown>(null);
  const secretOk = /^[\w.-]+\/[\w.-]+$/.test(secret.trim());
  const targetOk = target.trim().length > 1;

  const add = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    setError(null);
    if (!secretOk || !targetOk) return;
    setBusy(true);
    try {
      await post("/admin/notification-channels", { kind, target: target.trim(), secret_ref: secret.trim() });
      toast.push({ tone: "success", text: `${KIND[kind].title} channel ${target.trim()} added.` });
      setTarget(""); setSecret(""); setTouched(false);
      res.refresh();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const toggle = async (c: Channel, enabled: boolean) => {
    setToggleError(null);
    try {
      await put(`/admin/notification-channels/${encodeURIComponent(c.channel_id)}`, { enabled });
      toast.push({ tone: "success", text: `${KIND[c.kind]?.title ?? c.kind} channel ${c.target ?? ""} ${enabled ? "enabled" : "disabled"}.` });
      res.refresh();
    } catch (err) {
      setToggleError(err);
    }
  };

  if (res.loading && !res.data) return <SkeletonCard lines={5} />;

  return (
    <div className="space-y-4" data-testid="channels-tab">
      {res.error && !res.data && <ErrorState compact error={res.error} title="Notification channels could not load" onRetry={res.refresh} />}
      <div className="flex justify-end"><AnySourcePill meta={res} live={unwrapLive(res.data).meta} /></div>
      <div className="grid gap-3 lg:grid-cols-3">
        <Card title="In-app" icon={<Bell size={15} />} testId="channel-in_app" actions={<StatusChip status="live" tone="success" label="always on" />}>
          <p className="text-ui-xs leading-relaxed text-muted-foreground">Every alert appears in the bell and on the Alerts page within one poller cycle. It cannot be turned off.</p>
        </Card>
        {(["email", "slack_webhook"] as const).map((k) => {
          const list = rows.filter((c) => c.kind === k);
          const ready = list.some((c) => configured(c) && c.enabled !== false);
          return (
            <Card key={k} title={KIND[k].title} icon={KIND[k].icon} testId={`channel-${k}`}
              actions={ready ? <StatusChip status="live" tone="success" label="configured" /> : <StatusChip status="not_available" label="integration required" tone="neutral" />}>
              {list.length === 0 ? (
                <NotAvailable compact what={`${KIND[k].title} notifications`} integration={KIND[k].integration} />
              ) : (
                <ul className="space-y-2">
                  {list.map((c) => (
                    <li key={c.channel_id} className="flex items-center justify-between gap-2 rounded-md border border-border px-2.5 py-1.5">
                      <span className="min-w-0">
                        <span className="block truncate font-mono text-ui-xs">{c.target || "—"}</span>
                        <span className="block truncate text-ui-2xs text-muted-foreground">secret {c.secret_ref || "missing — integration required"}</span>
                      </span>
                      <Switch checked={c.enabled !== false} disabled={!canEdit || !configured(c)} label={`Enable ${c.target ?? c.channel_id}`}
                        onChange={(v) => void toggle(c, v)} testId={`channel-toggle-${c.channel_id}`} />
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          );
        })}
      </div>
      {toggleError ? <WriteError error={toggleError} onDismiss={() => setToggleError(null)} /> : null}
      {canEdit && (
        <Card title="Add a channel" icon={<Plus size={15} />} subtitle="Store the credential as a Databricks secret first, then reference it here as scope/key. The app never shows the secret.">
          <form onSubmit={add} className="grid gap-3 md:grid-cols-[12rem_minmax(0,1fr)_minmax(0,1fr)_auto] md:items-start" noValidate data-testid="channel-form">
            <Field label="Kind">
              {(id) => <Select id={id} value={kind} onChange={(e) => setKind(e.target.value as "email" | "slack_webhook")}><option value="email">Email</option><option value="slack_webhook">Slack webhook</option></Select>}
            </Field>
            <Field label={KIND[kind].targetLabel} error={touched && !targetOk ? "Required." : undefined}>
              {(id) => <TextInput id={id} value={target} onChange={(e) => setTarget(e.target.value)} placeholder={KIND[kind].placeholder} />}
            </Field>
            <Field label="Secret reference" error={touched && !secretOk ? "Use scope/key." : undefined} hint={KIND[kind].secretHint}>
              {(id) => <TextInput id={id} value={secret} onChange={(e) => setSecret(e.target.value)} placeholder={kind === "email" ? "pcc/smtp-relay" : "pcc/slack-webhook"} className="font-mono" />}
            </Field>
            <div className="md:pt-[22px]"><Button type="submit" variant="primary" disabled={busy}>{busy ? "Adding…" : "Add channel"}</Button></div>
            {error ? <div className="md:col-span-4"><WriteError error={error} onDismiss={() => setError(null)} /></div> : null}
          </form>
        </Card>
      )}
    </div>
  );
}
