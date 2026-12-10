// Ask Genie — conversational analytics over the governed gold tables (GET /api/genie/space, POST /api/genie/ask).
// A persistent banner says what Genie is NOT: it answers questions and never changes anything; actions go through
// Remediation, and answers link to the page where you would act. Follow-ups reuse the conversation id.
import { AnimatePresence, motion } from "framer-motion";
import { ArrowUp, Bot, ExternalLink, MessageSquarePlus, ShieldCheck, Sparkles, User } from "lucide-react";
import { FormEvent, KeyboardEvent, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Button, Card, EmptyState, ErrorState, PageHeader, Skeleton } from "../../components";
import { useApi } from "../../hooks/useApi";
import { ApiError, post } from "../../lib/api";
import { AnySourcePill, unwrapLive } from "../admin/shared";
import { GenieAnswer, RelatedLinks, relatedLinks, ResultView, RichText, SqlBlock } from "./answer";

interface Space { available?: boolean; space_id?: string | null; title?: string | null; sample_questions?: string[] | null; url?: string | null; reason?: string | null }
interface Turn { id: number; question: string; status: "pending" | "done" | "error"; answer?: GenieAnswer; error?: string }

const FAILED = new Set(["FAILED", "CANCELLED", "QUERY_RESULT_EXPIRED", "ERROR"]);

function Banner() {
  return (
    <div role="note" data-testid="genie-banner"
      className="sticky top-0 z-10 flex flex-wrap items-center gap-2 rounded-lg border border-info/35 bg-background/90 px-3 py-2 text-ui-xs backdrop-blur">
      <ShieldCheck size={15} className="shrink-0 text-info" />
      <span><b>Genie answers questions; it never changes anything</b> — actions go through <Link to="/remediation" className="font-semibold text-primary hover:underline">Remediation</Link>, with a plan, an approval and an audit trail.</span>
    </div>
  );
}

function Thinking() {
  return (
    <span className="inline-flex items-center gap-1" aria-label="Genie is thinking" data-testid="genie-thinking">
      {[0, 1, 2].map((i) => (
        <motion.span key={i} className="h-1.5 w-1.5 rounded-full bg-primary" animate={{ opacity: [0.25, 1, 0.25] }}
          transition={{ duration: 1.2, ease: "linear", repeat: Infinity, delay: i * 0.2 }} />
      ))}
    </span>
  );
}

export default function AskGenie() {
  const res = useApi<unknown>("/genie/space");
  const { data: space, meta: live } = unwrapLive<Space>(res.data);
  const available = !!space && space.available !== false && !res.error;
  const samples = useMemo(() => (Array.isArray(space?.sample_questions) ? space!.sample_questions.filter((q) => typeof q === "string" && q.trim()).slice(0, 8) : []), [space]);
  const [turns, setTurns] = useState<Turn[]>([]);
  const [question, setQuestion] = useState("");
  const [conversation, setConversation] = useState<string | null>(null);
  const seq = useRef(0);
  const end = useRef<HTMLDivElement | null>(null);
  const busy = turns.some((t) => t.status === "pending");

  useEffect(() => { end.current?.scrollIntoView?.({ behavior: "smooth", block: "end" }); }, [turns]);

  const ask = async (q: string) => {
    const text = q.trim();
    if (!text || busy || !available) return;
    const id = ++seq.current;
    setTurns((ts) => [...ts, { id, question: text, status: "pending" }]);
    setQuestion("");
    try {
      const answer = await post<GenieAnswer>("/genie/ask", { question: text, ...(conversation ? { conversation_id: conversation } : {}) });
      if (answer?.conversation_id) setConversation(answer.conversation_id);
      const failed = answer?.status && FAILED.has(String(answer.status).toUpperCase());
      setTurns((ts) => ts.map((t) => (t.id === id ? (failed
        ? { ...t, status: "error", error: answer.text || `Genie could not answer (${answer.status}).`, answer }
        : { ...t, status: "done", answer }) : t)));
    } catch (e) {
      const msg = e instanceof ApiError ? (e.status === 404 ? "The Genie endpoint (POST /api/genie/ask) is not deployed yet." : e.detail || e.message) : String(e);
      setTurns((ts) => ts.map((t) => (t.id === id ? { ...t, status: "error", error: msg } : t)));
    }
  };

  const submit = (e: FormEvent) => { e.preventDefault(); void ask(question); };
  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); void ask(question); }
  };
  const reset = () => { setTurns([]); setConversation(null); setQuestion(""); };
  const lastSuggestions = [...turns].reverse().find((t) => t.status === "done")?.answer?.suggested_questions?.filter(Boolean).slice(0, 4) ?? [];

  return (
    <div className="space-y-4" data-testid="genie-page">
      <PageHeader title="Ask Genie" icon={<Sparkles size={18} />} meta={res} subtitle="Ask questions of the governed estate in plain English — spend, access, findings, jobs. Genie answers; it never acts."
        actions={<>
          {live.live && <AnySourcePill live={live} />}
          {space?.url && <a href={space.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card/60 px-3 py-1.5 text-ui-xs font-semibold hover:bg-accent">Open the Genie space <ExternalLink size={12} /></a>}
          {turns.length > 0 && <Button size="sm" icon={<MessageSquarePlus size={13} />} onClick={reset} disabled={busy} data-testid="genie-new">New conversation</Button>}
        </>} />
      <Banner />

      {res.loading && !res.data ? (
        <div className="space-y-3"><Skeleton className="h-24 w-full rounded-xl" /><Skeleton className="h-12 w-full rounded-xl" /></div>
      ) : !available ? (
        <Card testId="genie-unavailable">
          <EmptyState icon={<Bot size={26} />} title="Ask Genie is not available on this deployment"
            message={<>
              {res.error ? (res.error.status === 404 ? "The Genie endpoint is not deployed yet." : `The Genie space could not be reached: ${res.error.message}`)
                : (space?.reason || "No Genie space is configured for this deployment, or the app cannot reach it").replace(/[.\s]*$/, ".")}
              {" "}The same questions can be answered on the pages themselves: <Link to="/cost/explorer" className="font-semibold text-primary hover:underline">Cost Explorer</Link>,{" "}
              <Link to="/security/access" className="font-semibold text-primary hover:underline">Access Explorer</Link> and{" "}
              <Link to="/security/findings" className="font-semibold text-primary hover:underline">Risk Findings</Link>.
            </>}
            action={res.error ? <Button size="sm" onClick={res.refresh}>Retry</Button> : undefined} />
        </Card>
      ) : (
        <>
          {turns.length === 0 && (
            <Card testId="genie-intro" title={space?.title || "Genie space"} icon={<Bot size={15} />}
              subtitle="Answers come from the row-filtered gold tables; each one shows the SQL it ran and the rows it returned.">
              {samples.length > 0 ? (
                <div className="flex flex-wrap gap-2" data-testid="genie-samples">
                  {samples.map((q) => (
                    <button key={q} type="button" onClick={() => void ask(q)}
                      className="rounded-full border border-border bg-card/60 px-3 py-1.5 text-left text-ui-xs font-medium transition hover:border-primary/50 hover:bg-primary/8">{q}</button>
                  ))}
                </div>
              ) : <p className="text-ui-xs text-muted-foreground">Type a question below — for example, which workspaces spent the most last week.</p>}
            </Card>
          )}

          <ol className="space-y-4" aria-label="Conversation" data-testid="genie-thread">
            <AnimatePresence initial={false}>
              {turns.map((t, i) => (
                <motion.li key={t.id} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4, ease: "easeOut" }} className="space-y-2" data-testid="genie-turn">
                  <div className="flex justify-end">
                    <div className="flex max-w-[80%] items-start gap-2 rounded-2xl rounded-tr-sm bg-primary/12 px-3.5 py-2 text-ui-sm">
                      <span>{t.question}</span><User size={14} className="mt-0.5 shrink-0 text-primary" />
                    </div>
                  </div>
                  <div className="glass rounded-2xl rounded-tl-sm p-3.5">
                    <div className="mb-2 flex items-center gap-2 text-ui-xs font-semibold text-muted-foreground"><Bot size={14} className="text-primary" /> Genie</div>
                    {t.status === "pending" && <Thinking />}
                    {t.status === "error" && <ErrorState compact title="No answer" error={t.error} onRetry={() => void ask(t.question)} />}
                    {t.status === "done" && t.answer && (
                      <div className="space-y-3" data-testid="genie-answer">
                        {t.answer.text ? <RichText text={t.answer.text} /> : !t.answer.rows?.length && <p className="text-ui-sm text-muted-foreground">Genie returned no text for this question.</p>}
                        {t.answer.sql && <SqlBlock sql={t.answer.sql} />}
                        <ResultView answer={t.answer} index={i} />
                        <RelatedLinks links={relatedLinks(t.answer, t.question)} />
                      </div>
                    )}
                  </div>
                </motion.li>
              ))}
            </AnimatePresence>
          </ol>
          <div ref={end} />

          {lastSuggestions.length > 0 && !busy && (
            <div className="flex flex-wrap items-center gap-1.5" data-testid="genie-suggestions">
              <span className="text-ui-2xs font-semibold uppercase tracking-wide text-muted-foreground">Follow up</span>
              {lastSuggestions.map((q) => (
                <button key={q} type="button" onClick={() => void ask(q)} className="rounded-full border border-border px-2.5 py-1 text-ui-xs hover:border-primary/50 hover:bg-primary/8">{q}</button>
              ))}
            </div>
          )}

          <form onSubmit={submit} className="glass sticky bottom-0 flex items-end gap-2 rounded-xl p-2" data-testid="genie-form">
            <label htmlFor="genie-question" className="sr-only">Your question</label>
            <textarea id="genie-question" name="question" rows={2} value={question} onChange={(e) => setQuestion(e.target.value)} onKeyDown={onKey}
              placeholder={conversation ? "Ask a follow-up…" : "Ask about spend, access, findings or jobs…"} disabled={busy}
              className="min-h-[44px] flex-1 resize-none bg-transparent px-2 py-1.5 text-ui-sm outline-none placeholder:text-muted-foreground" />
            <Button type="submit" variant="cta" icon={<ArrowUp size={15} />} disabled={busy || !question.trim()} data-testid="genie-ask">Ask</Button>
          </form>
          <p className="text-ui-2xs text-muted-foreground">Enter to send · Shift + Enter for a new line · results are capped at 500 rows.</p>
        </>
      )}
    </div>
  );
}
