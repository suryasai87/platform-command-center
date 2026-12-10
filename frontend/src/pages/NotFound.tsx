import { Compass } from "lucide-react";
import { Link, useLocation } from "react-router-dom";
import { EmptyState } from "../components/EmptyState";

export default function NotFound() {
  const { pathname } = useLocation();
  return (
    <div className="py-10" data-testid="not-found">
      <EmptyState icon={<Compass size={26} />} title="This page does not exist"
        message={<>Nothing is registered at <span className="font-mono">{pathname}</span>.</>}
        action={<Link to="/" className="mt-2 rounded-lg bg-primary px-3 py-1.5 text-ui-sm font-semibold text-primary-foreground">Go to the Command Center</Link>} />
    </div>
  );
}
