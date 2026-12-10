import { Suspense, useEffect, useRef, useState } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { ErrorBoundary } from "../components/ErrorBoundary";
import { Navbar } from "./Navbar";
import { PageSkeleton } from "./PageSkeleton";
import { Sidebar } from "./Sidebar";

/** App shell: fixed navbar + sidebar + one scroll container. Each route gets its own ErrorBoundary + Suspense. */
export function Layout() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { pathname } = useLocation();
  const main = useRef<HTMLElement | null>(null);
  useEffect(() => {
    main.current?.scrollTo?.({ top: 0 });
  }, [pathname]);
  return (
    <div className="app-ambient flex h-screen flex-col">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[2000] focus:rounded focus:bg-primary focus:px-3 focus:py-1.5 focus:text-primary-foreground">Skip to content</a>
      <Navbar onMenu={() => setMobileOpen(true)} />
      <div className="flex min-h-0 flex-1 pt-14">
        <Sidebar mobileOpen={mobileOpen} onClose={() => setMobileOpen(false)} />
        <main id="main" ref={main} className="min-w-0 flex-1 overflow-y-auto" data-testid="main">
          <div className="mx-auto w-full max-w-[1760px] px-4 py-5 md:px-6 md:py-6">
            <ErrorBoundary resetKey={pathname} label="This page">
              <Suspense fallback={<PageSkeleton />}>
                <Outlet />
              </Suspense>
            </ErrorBoundary>
          </div>
        </main>
      </div>
    </div>
  );
}
