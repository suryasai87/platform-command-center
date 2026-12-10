import { Hammer } from "lucide-react";
import { Card } from "./Card";
import { EmptyState } from "./EmptyState";
import { PageHeader } from "./PageHeader";

/**
 * PLACEHOLDER for a route whose page is being built by another track. Each placeholder file says its owner;
 * the owner replaces the whole file (keep the default export and the route path).
 */
export function PlaceholderPage({ title, subtitle, owner, endpoints = [] }: {
  title: string;
  subtitle?: string;
  /** owning track, e.g. "frontend-security" */
  owner: string;
  /** API endpoints the page will read */
  endpoints?: string[];
}) {
  return (
    <div data-testid="placeholder-page" data-owner={owner}>
      <PageHeader title={title} subtitle={subtitle} />
      <Card>
        <EmptyState icon={<Hammer size={24} />} title="This page is being built"
          message={<>Placeholder — owned by <span className="font-mono">{owner}</span>.{endpoints.length ? <> It will read {endpoints.map((e, i) => <span key={e}>{i ? ", " : " "}<span className="font-mono">{e}</span></span>)}.</> : null}</>} />
      </Card>
    </div>
  );
}
