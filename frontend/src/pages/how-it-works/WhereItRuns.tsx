// "Where it runs": deep links to every resource this deployment runs on, from GET /api/platform/resources (built by
// the backend from the injected settings — another workspace gets its own links). Links open in a new tab and use the
// viewer's own permissions. A failed call never fails the page: the panel says the links are unavailable.
import { motion } from "framer-motion";
import { Bot, Cpu, Database, ExternalLink, Layers, Server, Workflow } from "lucide-react";
import { ReactNode } from "react";
import { Card, Skeleton } from "../../components";
import type { ApiState } from "../../hooks/useApi";
import type { PlatformResources, ResourceItem } from "../../lib/types";

const GROUP_ICON: Record<string, ReactNode> = {
  Lakebase: <Database size={15} />,
  "Unity Catalog": <Layers size={15} />,
  Jobs: <Workflow size={15} />,
  Compute: <Cpu size={15} />,
  Genie: <Bot size={15} />,
};

export function groupsOf(data: PlatformResources | null): { group: string; items: ResourceItem[] }[] {
  const items = Array.isArray(data?.items) ? data!.items.filter((i) => i && typeof i.label === "string") : [];
  const order = Array.isArray(data?.groups) && data!.groups.length ? data!.groups : [...new Set(items.map((i) => i.group))];
  const extra = [...new Set(items.map((i) => i.group))].filter((g) => !order.includes(g));
  return [...order, ...extra].map((group) => ({ group, items: items.filter((i) => i.group === group) })).filter((g) => g.items.length > 0);
}

/** `res` = the page's useApi("/platform/resources") result. */
export function WhereItRuns({ res }: { res: ApiState<PlatformResources> }) {
  const groups = groupsOf(res.data);
  const note = res.data?.note || "Links open in a new tab and use your own permissions.";

  return (
    <Card testId="where-it-runs" title="Where it runs" icon={<Server size={16} />}
      subtitle="Every resource this deployment runs on. Opening one uses your own permissions — the app's access is not shared.">
      {res.loading && !res.data ? (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3" role="status" aria-label="Loading deployment links…">
          {Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-28 w-full rounded-lg" />)}
        </div>
      ) : res.error || groups.length === 0 ? (
        <p className="rounded-lg border border-dashed border-border px-3 py-2.5 text-ui-xs text-muted-foreground" data-testid="where-it-runs-unavailable">
          Deployment links are not available right now{res.error ? ` (${res.error.status === 404 ? "the resources endpoint is not deployed" : res.error.message})` : ""}.
          The diagram above still describes the deployment; the Admin → Jobs tab shows job status.
        </p>
      ) : (
        <>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {groups.map((g, gi) => (
              <motion.div key={g.group} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4, ease: "easeOut", delay: gi * 0.06 }}
                className="rounded-lg border border-border bg-card/50 p-3" data-testid="where-group" data-group={g.group}>
                <div className="mb-2 flex items-center gap-2 text-ui-sm font-bold">
                  <span className="grid h-7 w-7 place-items-center rounded-md bg-primary/12 text-primary">{GROUP_ICON[g.group] ?? <Server size={15} />}</span>
                  {g.group}
                </div>
                <ul className="space-y-1.5">
                  {g.items.map((it) => (
                    <li key={`${it.label}-${it.detail}`} className="min-w-0">
                      <div className="text-ui-2xs font-semibold uppercase tracking-wide text-muted-foreground">{it.label}</div>
                      {it.url ? (
                        <a href={it.url} target="_blank" rel="noreferrer" data-testid="where-link"
                          className="group inline-flex max-w-full items-center gap-1 font-mono text-ui-xs text-info hover:underline">
                          <span className="truncate">{it.detail}</span>
                          <ExternalLink size={11} className="shrink-0 opacity-70 group-hover:opacity-100" aria-label="opens in a new tab" />
                        </a>
                      ) : (
                        <span className="block truncate font-mono text-ui-xs" data-testid="where-value" title={it.detail}>{it.detail}</span>
                      )}
                    </li>
                  ))}
                </ul>
              </motion.div>
            ))}
          </div>
          <p className="mt-3 text-ui-2xs text-muted-foreground">{note}</p>
        </>
      )}
    </Card>
  );
}
