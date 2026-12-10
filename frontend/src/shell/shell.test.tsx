import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderAppAt, stubFetch } from "../test/render";
import { NAV, NAV_ITEMS } from "./nav";
import { openCount } from "./AlertsBell";

const admin = { "/api/me": meFixture() };

describe("routing", () => {
  it.each(NAV_ITEMS.map((i) => [i.path, i.label, i.owner] as const))("renders %s without crashing", async (path) => {
    stubFetch(admin);
    renderAppAt(path);
    expect(await screen.findByTestId("page-header", {}, { timeout: 4000 })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1 })).toBeInTheDocument();
    expect(screen.queryByTestId("error-boundary")).not.toBeInTheDocument();
    expect(screen.getByTestId("navbar")).toBeInTheDocument();
  });

  it("nested routes render their page; unknown routes render the 404 page", async () => {
    stubFetch(admin);
    renderAppAt("/security/alerts/0a1b2c");
    expect(await screen.findByRole("heading", { level: 1, name: "Alerts" })).toBeInTheDocument();
  });

  it.each(["/nope", "/security/unknown", "/cost/x/y"])("%s → not found", async (path) => {
    stubFetch(admin);
    renderAppAt(path);
    expect(await screen.findByTestId("not-found")).toHaveTextContent(path);
  });

  it("still renders when /api/me fails", async () => {
    stubFetch({ "/api/me": { __status: 500, __body: { detail: "boom", code: "internal" } } });
    renderAppAt("/");
    expect(await screen.findByTestId("page-header", {}, { timeout: 4000 })).toBeInTheDocument();
    expect(screen.getByTestId("user-chip")).toHaveAttribute("title", "Signed-in user unavailable");
  });
});

describe("sidebar", () => {
  it("lists the groups in order with How It Works first", async () => {
    stubFetch(admin);
    renderAppAt("/how-it-works");
    await screen.findByTestId("page-header", {}, { timeout: 4000 });
    const sidebar = screen.getByTestId("sidebar");
    const sections = within(sidebar).getAllByTestId(/^nav-section-/).map((s) => s.getAttribute("data-testid"));
    expect(sections).toEqual(NAV.map((s) => `nav-section-${s.id}`));
    expect(sections).toEqual(["nav-section-start", "nav-section-security", "nav-section-cost", "nav-section-operations", "nav-section-platform"]);
    const links = within(sidebar).getAllByRole("link");
    expect(links[0]).toHaveTextContent("How It Works");
    expect(links[1]).toHaveTextContent("Command Center");
    expect(within(sidebar).getByTestId("nav-how-it-works")).toHaveAttribute("aria-current", "page");
    expect(within(sidebar).getByTestId("nav-admin")).toBeInTheDocument();
  });

  it("hides Admin from a viewer", async () => {
    stubFetch({ "/api/me": meFixture({ email: "v@example.com", roles: ["viewer"], is_platform_admin: false, admin_source: null }) });
    renderAppAt("/");
    await screen.findByTestId("page-header", {}, { timeout: 4000 });
    await waitFor(() => expect(screen.queryByTestId("nav-admin")).not.toBeInTheDocument());
    expect(screen.getByTestId("nav-security-alerts")).toBeInTheDocument();
  });

  it("persists the collapsed state", async () => {
    stubFetch(admin);
    renderAppAt("/");
    await screen.findByTestId("page-header", {}, { timeout: 4000 });
    fireEvent.click(screen.getByTestId("sidebar-collapse"));
    expect(screen.getByTestId("sidebar")).toHaveAttribute("data-collapsed", "true");
    expect(localStorage.getItem("pcc-sidebar-collapsed")).toBe("true");
  });
});

describe("navbar", () => {
  it("toggles and persists the theme", async () => {
    stubFetch(admin);
    renderAppAt("/");
    await screen.findByTestId("page-header", {}, { timeout: 4000 });
    fireEvent.click(screen.getByTestId("theme-toggle"));
    expect(document.documentElement.classList.contains("light")).toBe(true);
    expect(localStorage.getItem("pcc-theme")).toBe("light");
    fireEvent.click(screen.getByTestId("theme-toggle"));
    expect(document.documentElement.classList.contains("dark")).toBe(true);
  });

  it("hides the alerts badge when /api/alerts/summary is missing", async () => {
    const { calls } = stubFetch(admin);
    renderAppAt("/");
    await screen.findByTestId("page-header", {}, { timeout: 4000 });
    await waitFor(() => expect(calls.some((c) => c.includes("/api/alerts/summary"))).toBe(true));
    expect(screen.queryByTestId("alerts-badge")).not.toBeInTheDocument();
    expect(screen.getByTestId("alerts-bell")).toHaveAttribute("href", "/security/alerts");
  });

  it.each([
    ["plain", { open: 7, critical: 2 }],
    ["envelope", env({ open: 7, critical: 2 })],
  ])("shows the open-alert count (%s body)", async (_kind, body) => {
    stubFetch({ ...admin, "/api/alerts/summary": body });
    renderAppAt("/");
    const badge = await screen.findByTestId("alerts-badge");
    expect(badge).toHaveTextContent("7");
    expect(badge).toHaveAttribute("data-critical", "true");
    expect(screen.getByTestId("alerts-bell")).toHaveAccessibleName("Alerts: 7 open (2 critical)");
  });

  it("counts by_severity when open is absent, and an empty summary hides the badge", () => {
    expect(openCount({ by_severity: { critical: 1, high: 3, low: 2 } })).toEqual({ open: 6, critical: 1 });
    expect(openCount({})).toEqual({ open: 0, critical: 0 });
    expect(openCount(null)).toEqual({ open: 0, critical: 0 });
  });

  it("search says it is not available yet on a 404", async () => {
    stubFetch(admin);
    renderAppAt("/");
    await screen.findByTestId("page-header", {}, { timeout: 4000 });
    fireEvent.change(screen.getByRole("combobox", { name: "Global search" }), { target: { value: "ava" } });
    expect(await screen.findByTestId("search-unavailable")).toHaveTextContent("Search is not available yet");
  });

  it("search lists results and navigates to the chosen one", async () => {
    stubFetch({ ...admin, "/api/search": env({ results: [
      { kind: "principal", id: "USER:a@example.com", label: "Ava Example", sublabel: "a@example.com", route: "/security/access?principal=USER:a@example.com" },
      { kind: "finding", id: "f1", label: "Broad catalog grant", route: "/security/findings/f1" },
    ] }) });
    const { router } = renderAppAt("/");
    await screen.findByTestId("page-header", {}, { timeout: 4000 });
    const box = screen.getByRole("combobox", { name: "Global search" });
    fireEvent.change(box, { target: { value: "ava" } });
    const results = await screen.findAllByTestId("search-result");
    expect(results).toHaveLength(2);
    fireEvent.keyDown(box, { key: "ArrowDown" });
    await act(async () => { fireEvent.keyDown(box, { key: "Enter" }); });
    await waitFor(() => expect(router.state.location.pathname).toBe("/security/findings/f1"));
  });

  it("user menu lists roles and links admins to Admin", async () => {
    stubFetch({ "/api/me": meFixture({ roles: ["platform_admin", "approver", "viewer"] }) });
    renderAppAt("/");
    await screen.findByTestId("page-header", {}, { timeout: 4000 });
    fireEvent.click(await screen.findByTestId("user-chip"));
    const menu = screen.getByTestId("user-menu");
    expect(within(menu).getByTestId("user-roles")).toHaveTextContent("Platform admin");
    expect(within(menu).getByTestId("user-roles")).toHaveTextContent("Approver");
    expect(within(menu).getByRole("menuitem")).toHaveAttribute("href", "/admin");
    expect(screen.getByTestId("mode-chip")).toHaveTextContent("Live: sandbox only");
  });

  it("shows read-only mode in kiosk deployments", async () => {
    stubFetch({ "/api/me": meFixture({ kiosk: true }) });
    renderAppAt("/");
    expect(await screen.findByTestId("mode-chip")).toHaveTextContent("Read-only");
  });
});
