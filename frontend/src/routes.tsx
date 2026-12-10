import { ComponentType, lazy, LazyExoticComponent } from "react";
import { RouteObject } from "react-router-dom";
import { Layout } from "./shell/Layout";
import { NAV_ITEMS } from "./shell/nav";

// Every page is a lazy chunk; Layout wraps each in an ErrorBoundary (reset on navigation) + Suspense.
// Pages marked `nested` in shell/nav.ts are registered as "<path>/*", so a page can own sub-routes
// (e.g. /security/alerts/:alertId → read `useParams()["*"]` or render nested <Routes> inside the page).
type Page = LazyExoticComponent<ComponentType>;

export const PAGES: Record<string, Page> = {
  "/": lazy(() => import("./pages/command-center/CommandCenter")),
  "/how-it-works": lazy(() => import("./pages/how-it-works/HowItWorks")),
  "/security": lazy(() => import("./pages/security/SecurityOverview")),
  "/security/alerts": lazy(() => import("./pages/security/Alerts")),
  "/security/access": lazy(() => import("./pages/security/AccessExplorer")),
  "/security/privileged": lazy(() => import("./pages/security/Privileged")),
  "/security/findings": lazy(() => import("./pages/security/Findings")),
  "/security/certifications": lazy(() => import("./pages/security/Certifications")),
  "/security/history": lazy(() => import("./pages/security/History")),
  "/security/compliance": lazy(() => import("./pages/security/Compliance")),
  "/cost": lazy(() => import("./pages/cost/CostOverview")),
  "/cost/explorer": lazy(() => import("./pages/cost/CostExplorer")),
  "/cost/anomalies": lazy(() => import("./pages/cost/Anomalies")),
  "/cost/budgets": lazy(() => import("./pages/cost/Budgets")),
  "/cost/optimization": lazy(() => import("./pages/cost/Optimization")),
  "/cost/chargeback": lazy(() => import("./pages/cost/Chargeback")),
  "/remediation": lazy(() => import("./pages/remediation/Remediation")),
  "/audit": lazy(() => import("./pages/audit/AuditTrail")),
  "/genie": lazy(() => import("./pages/genie/AskGenie")),
  "/data-model": lazy(() => import("./pages/data-model/DataModel")),
  "/coverage": lazy(() => import("./pages/coverage/Coverage")),
  "/admin": lazy(() => import("./pages/admin/Admin")),
};

const NotFound = lazy(() => import("./pages/NotFound"));

function routeFor(path: string, nested: boolean | undefined): RouteObject {
  const Page = PAGES[path];
  if (path === "/") return { index: true, element: <Page /> };
  const rel = path.slice(1);
  return { path: nested ? `${rel}/*` : rel, element: <Page /> };
}

export const PAGE_ROUTES: RouteObject[] = [
  ...NAV_ITEMS.map((i) => routeFor(i.path, i.nested)),
  { path: "*", element: <NotFound /> },
];

export const ROUTES: RouteObject[] = [{ path: "/", element: <Layout />, children: PAGE_ROUTES }];
