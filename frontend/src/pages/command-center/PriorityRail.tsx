// The brief's implementation priority as a compact progress rail. Each stage's state is derived from what is actually
// answering right now (data present / module mounted) — never a hard-coded "done".
import { motion } from "framer-motion";
import { Link } from "react-router-dom";
import { Tooltip } from "../../components";

export type StageState = "live" | "partial" | "off";
export interface Stage { id: string; label: string; to: string; state: StageState; evidence: string }

const DOT: Record<StageState, string> = { live: "bg-success", partial: "bg-warning", off: "bg-muted-foreground/40" };
const LABEL: Record<StageState, string> = { live: "Live", partial: "Partial", off: "Not connected" };

export function PriorityRail({ stages }: { stages: Stage[] }) {
  const live = stages.filter((s) => s.state === "live").length;
  return (
    <nav aria-label="Implementation priority" className="glass rounded-xl px-4 py-3" data-testid="priority-rail">
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
        <span className="text-ui-2xs font-bold uppercase tracking-[0.14em] text-muted-foreground">Implementation priority</span>
        <span className="text-ui-2xs text-muted-foreground"><span className="font-mono text-foreground">{live}/{stages.length}</span> stages live in this deployment</span>
      </div>
      <ol className="relative grid grid-cols-2 gap-x-2 gap-y-3 sm:grid-cols-4 xl:grid-cols-7">
        <span aria-hidden="true" className="absolute left-[6px] right-[6px] top-[5px] hidden h-px bg-border xl:block" />
        {stages.map((s, i) => (
          <motion.li key={s.id} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4, ease: "easeOut", delay: i * 0.05 }}
            className="relative min-w-0" data-testid="priority-stage" data-state={s.state}>
            <Tooltip width={260} content={<span className="block space-y-1"><span className="block font-semibold">{i + 1}. {s.label} — {LABEL[s.state]}</span><span className="block text-muted-foreground">{s.evidence}</span></span>}>
              <Link to={s.to} className="group flex min-w-0 flex-col gap-1 rounded outline-none focus-visible:ring-2 focus-visible:ring-ring">
                <span className="relative flex items-center gap-2">
                  <span className={`relative z-[1] h-[11px] w-[11px] shrink-0 rounded-full ring-2 ring-background ${DOT[s.state]}`}>
                    {s.state === "live" && <motion.span className="absolute inset-0 rounded-full bg-success" animate={{ scale: [1, 1.9], opacity: [0.45, 0] }} transition={{ duration: 1.8, ease: "linear", repeat: Infinity }} />}
                  </span>
                  <span className="font-mono text-ui-2xs text-muted-foreground">{String(i + 1).padStart(2, "0")}</span>
                </span>
                <span className="truncate text-ui-xs font-semibold group-hover:underline">{s.label}</span>
                <span className={`text-ui-2xs ${s.state === "live" ? "text-success" : s.state === "partial" ? "text-warning" : "text-muted-foreground"}`}>{LABEL[s.state]}</span>
              </Link>
            </Tooltip>
          </motion.li>
        ))}
      </ol>
    </nav>
  );
}
