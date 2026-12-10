// Jobs (GET /api/admin/jobs, read live from the Jobs API): setup / collect / audit / executor with schedule, pause state
// and the last run. "Run now" exists for collect (platform or FinOps admin) and audit (platform admin) only — setup
// and the break-glass executor are never started from here.
import { ExternalLink, Play, Workflow } from "lucide-react";
import { useMemo, useState } from "react";
import { Button, Card, EmptyState, ErrorState, KeyValue, SkeletonCard, StatusChip } from "../../components";
import { useApi } from "../../hooks/useApi";
import { post } from "../../lib/api";
import { ago, dateTime, duration } from "../../lib/format";
import { itemsOf, LivePill, unwrapLive } from "./shared";
import { useToast, WriteError } from "./ui";

interface LastRun { run_id: string | number | null; state: string | null; result: string | null; started_at: string | null; duration_s: number | null; url: string | null }
export interface JobRow { key: "setup" | "collect" | "audit" | "executor" | string; job_id: string | number | null; name: string | null; schedule: string | null; paused: boolean | null; last_run: LastRun | null }

const JOB_INFO: Record<string, string> = {
  setup: "Creates the UC schemas, row filters, sandbox objects and app grants. Run once per deployment.",
  collect: "Full reconciliation every 4 h: snapshot, diffs, findings, cost, forecast, recommendations, then load_serving.",
  audit: "Near-real-time every 30 min: privilege events from the audit log and hourly cost.",
  executor: "Break-glass executor: runs SCIM changes on sandbox identities for approved requests only.",
};
const ORDER = ["setup", "collect", "audit", "executor"];

export function JobsTab({ canRunCollect, canRunAudit }: { canRunCollect: boolean; canRunAudit: boolean }) {
  const res = useApi<unknown>("/admin/jobs");
  const toast = useToast();
  const live = unwrapLive(res.data).meta;
  const rows = useMemo(() => itemsOf<JobRow>(res.data).filter((j) => j && j.key).sort((a, b) => ORDER.indexOf(a.key) - ORDER.indexOf(b.key)), [res.data]);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<{ key: string; e: unknown } | null>(null);

  const run = async (j: JobRow) => {
    setBusy(j.key);
    setError(null);
    try {
      const out = await post<{ run_id?: string | number; url?: string }>(`/admin/jobs/${j.key}/run`);
      toast.push({ tone: "success", text: `${j.name || j.key} started${out?.run_id ? ` (run ${out.run_id})` : ""}.`, link: out?.url ? { href: out.url, label: "Open the run" } : undefined });
      res.refresh();
    } catch (e) {
      setError({ key: j.key, e });
    } finally {
      setBusy(null);
    }
  };

  if (res.loading && !res.data) return <div className="grid gap-3 lg:grid-cols-2"><SkeletonCard /><SkeletonCard /></div>;
  if (res.error && !res.data) return <ErrorState error={res.error} title="Job status could not load" onRetry={res.refresh} />;
  if (!rows.length) return <EmptyState icon={<Workflow size={22} />} title="No jobs reported" message="The bundle's jobs appear here once it is deployed." />;

  return (
    <div className="space-y-3" data-testid="jobs-tab">
      <div className="flex justify-end">{(live.live || res.source === "live") && <LivePill as_of={live.as_of ?? res.as_of} degraded_reason={live.degraded_reason ?? res.degraded_reason} what="Read live from the Jobs API at request time." />}</div>
      <div className="grid gap-3 lg:grid-cols-2">
        {rows.map((j, i) => {
          const runnable = (j.key === "collect" && canRunCollect) || (j.key === "audit" && canRunAudit);
          const lr = j.last_run;
          const status = lr?.result || lr?.state;
          return (
            <Card key={j.key} delay={i} testId={`job-${j.key}`} title={j.name || j.key} icon={<Workflow size={15} />} subtitle={JOB_INFO[j.key]}>
              <div className="mb-3 flex min-h-[28px] flex-wrap items-center gap-2">
                {j.paused ? <StatusChip status="paused" tone="warning" /> : j.schedule ? <StatusChip status="scheduled" tone="info" /> : <StatusChip status="on_demand" tone="neutral" label="on demand" />}
                {runnable && <Button size="sm" variant="primary" icon={<Play size={12} />} className="ml-auto" disabled={busy === j.key} onClick={() => void run(j)} data-testid={`run-${j.key}`}>{busy === j.key ? "Starting…" : "Run now"}</Button>}
              </div>
              <KeyValue columns={3} items={[
                { label: "Schedule", value: j.schedule || "on demand", mono: !!j.schedule },
                { label: "Last run", value: status ? <StatusChip status={status} /> : "never" },
                { label: "Started", value: lr?.started_at ? <span title={dateTime(lr.started_at)}>{ago(lr.started_at)}</span> : null },
                { label: "Duration", value: typeof lr?.duration_s === "number" ? duration(lr.duration_s / 60) : null },
                { label: "Job id", value: j.job_id ? String(j.job_id) : "not configured", mono: true },
                { label: "Run", value: lr?.url ? <a href={lr.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-info hover:underline">open <ExternalLink size={11} /></a> : null },
              ]} />
              {error?.key === j.key ? <div className="mt-3"><WriteError error={error.e} onDismiss={() => setError(null)} testId={`run-error-${j.key}`} /></div> : null}
            </Card>
          );
        })}
      </div>
    </div>
  );
}
