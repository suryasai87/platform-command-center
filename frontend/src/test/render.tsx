// Test helpers for every page/component test (import from "../../test/render").
import { render, RenderOptions } from "@testing-library/react";
import { ReactElement, ReactNode } from "react";
import { createMemoryRouter, MemoryRouter, Route, RouterProvider, Routes } from "react-router-dom";
import { vi } from "vitest";
import { MeProvider } from "../context/Me";
import { ThemeProvider } from "../context/Theme";
import type { Me } from "../lib/types";
import { ROUTES } from "../routes";

export type Fixture = unknown | { __status: number; __body?: unknown } | { __reject: true };

/**
 * Stub fetch by URL prefix ("/api/cost/overview" matches "/api/cost/overview?days=30"); the longest prefix wins.
 * A value of {__status, __body} returns that status; {__reject: true} simulates a network failure; a function
 * `(url, init) => Fixture` computes the answer; unmatched URLs return 404 {detail, code: "not_found"}.
 */
export function stubFetch(routes: Record<string, Fixture | ((url: string, init?: RequestInit) => Fixture)>) {
  const calls: string[] = [];
  const bodies: unknown[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push(`${init?.method || "GET"} ${url}`);
    bodies.push(init?.body ? JSON.parse(String(init.body)) : undefined);
    const key = Object.keys(routes).sort((a, b) => b.length - a.length).find((k) => url.startsWith(k));
    let hit = key ? routes[key] : undefined;
    if (typeof hit === "function") hit = (hit as (u: string, i?: RequestInit) => Fixture)(url, init);
    const h = hit as Record<string, unknown> | undefined;
    if (h && typeof h === "object" && "__reject" in h) throw new TypeError("Failed to fetch");
    const status = h && typeof h === "object" && "__status" in h ? (h.__status as number) : hit === undefined ? 404 : 200;
    const body = h && typeof h === "object" && "__status" in h ? h.__body ?? { detail: "error", code: "error" }
      : hit === undefined ? { detail: `no fixture for ${url}`, code: "not_found" } : hit;
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  });
  vi.stubGlobal("fetch", fn);
  return { fn, calls, bodies };
}

/** Envelope helper for fixtures. */
export const env = <T,>(data: T, source: "lakebase" | "warehouse" | "synthetic" = "lakebase", degraded_reason?: string) =>
  ({ source, as_of: "2026-12-09T06:00:00Z", degraded_reason: degraded_reason ?? null, data });

/** A /api/me body. */
export function meFixture(over: Partial<Me> = {}): Me {
  return {
    email: "pat.admin@example.com", display_name: "Pat Admin", roles: ["platform_admin", "viewer"], is_platform_admin: true,
    admin_source: "deployer", anonymous: false, kiosk: false, execution_mode: "sandbox_live", app_name: "platform-command-center",
    version: "0.1.0", role_store: { ok: true, error: null }, ...over,
  };
}

/** Render inside MemoryRouter + Theme + Me providers (providers via `wrapper`, so rerender keeps state). */
export function renderWithApp(ui: ReactElement, { route = "/", path, ...opts }: { route?: string; path?: string } & Omit<RenderOptions, "wrapper"> = {}) {
  const Wrapper = ({ children }: { children: ReactNode }) => (
    <MemoryRouter initialEntries={[route]}>
      <ThemeProvider>
        <MeProvider>
          {path ? <Routes><Route path={path} element={children} /><Route path="*" element={<div data-testid="navigated-away" />} /></Routes> : children}
        </MeProvider>
      </ThemeProvider>
    </MemoryRouter>
  );
  return render(ui, { wrapper: Wrapper, ...opts });
}

/** Render the whole app (shell + routes) at `route`. */
export function renderAppAt(route: string) {
  const router = createMemoryRouter(ROUTES, { initialEntries: [route] });
  const utils = render(
    <ThemeProvider>
      <MeProvider>
        <RouterProvider router={router} />
      </MeProvider>
    </ThemeProvider>,
  );
  return { ...utils, router };
}
