import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Alerts from "./Alerts";
import { alert, alertDetail } from "./testFixtures";

const summary = env({ open: 6, critical: 2, by_severity: { critical: 2, high: 3, medium: 1, low: 0 }, latest_at: "2026-12-09T06:01:00Z",
  poller: { status: "ok", last_run_at: new Date().toISOString(), last_ok_at: new Date().toISOString(), interval_s: 120 } });
const viewer = meFixture({ roles: ["viewer"], is_platform_admin: false, admin_source: null });
const list = (items = [alert(), alert({ alert_id: "al-002", severity: "high", title: "Cluster CAN_MANAGE to users", source: "audit", granting_actor: "omar@example.com", is_sandbox: false })]) =>
  env({ items, total: items.length, facets: { severity: { critical: 1, high: 1 } } });

afterEach(() => { vi.useRealTimers(); });

describe("Alerts inbox", () => {
  it("lists alerts with filters, poller status and counts; actor shows pending audit correlation", async () => {
    const s = stubFetch({ "/api/me": meFixture(), "/api/alerts/summary": summary, "/api/alerts": list() });
    renderWithApp(<Alerts />, { route: "/security/alerts?severity=critical", path: "/security/alerts/*" });
    const table = await screen.findByTestId("alerts-table");
    expect(within(table).getAllByTestId("data-row")).toHaveLength(2);
    expect(within(table).getAllByText("pending audit correlation").length).toBeGreaterThan(0);
    expect(screen.getByTestId("poller-chip")).toHaveAttribute("data-state", "live");
    expect(screen.getByTestId("count-critical")).toHaveTextContent("2");
    expect(s.calls.some((c) => c.startsWith("GET /api/alerts?") && c.includes("severity=critical"))).toBe(true);
  });

  it("defaults the inbox to active alerts; All sends no status filter", async () => {
    const s = stubFetch({ "/api/me": meFixture(), "/api/alerts/summary": summary, "/api/alerts": list() });
    renderWithApp(<Alerts />, { route: "/security/alerts", path: "/security/alerts/*" });
    await screen.findByTestId("alerts-table");
    expect(s.calls.some((c) => c.startsWith("GET /api/alerts?") && c.includes("status=active"))).toBe(true);
    fireEvent.change(screen.getByLabelText("Status"), { target: { value: "" } });
    await waitFor(() => expect(s.calls.some((c) => c.startsWith("GET /api/alerts?") && !c.includes("status="))).toBe(true));
  });

  it("the alert drawer shows every required field, evidence, timeline, related events and suggested actions", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/alerts/summary": summary, "/api/alerts/al-001": env(alertDetail()), "/api/alerts": list() });
    renderWithApp(<Alerts />, { route: "/security/alerts/al-001", path: "/security/alerts/*" });
    const drawer = await screen.findByTestId("alert-drawer");
    await within(drawer).findByTestId("alert-facts");
    expect(within(drawer).getByTestId("alert-identity")).toHaveTextContent("3c00cb6d-70a8");
    expect(within(drawer).getByTestId("alert-resource")).toHaveTextContent("hls.platform_cc_sandbox.patients_pii_demo");
    expect(within(drawer).getByTestId("alert-privilege")).toHaveTextContent("MANAGE");
    expect(within(drawer).getByTestId("alert-actor")).toHaveTextContent("pending audit correlation");
    expect(within(drawer).getByTestId("alert-time")).toHaveTextContent("pending audit correlation");
    expect(within(drawer).getByTestId("alert-detected")).toBeInTheDocument();
    expect(within(drawer).getByTestId("alert-perm-source")).toHaveTextContent("direct");
    expect(within(drawer).getByTestId("alert-risk-class")).toHaveTextContent("Privilege escalation");
    expect(within(drawer).getByTestId("alert-impact")).toHaveTextContent("grant itself");
    expect(within(drawer).getByTestId("alert-evidence")).toHaveTextContent("MANAGE");
    expect(within(drawer).getAllByTestId("timeline-item")).toHaveLength(1);
    expect(within(drawer).getByTestId("related-privilege-event")).toHaveTextContent("unityCatalog.updatePermissions");
    const revoke = within(drawer).getByTestId("suggested-uc_revoke");
    expect(revoke).toHaveTextContent("Revoke MANAGE");
    expect(revoke).toHaveTextContent("LIVE");
    expect(within(drawer).getByTestId("suggested-review")).toBeInTheDocument();
    expect(within(drawer).getByTestId("alert-ack")).toBeEnabled();
  });

  it("acknowledge / dismiss post the status with a note; dismiss needs a reason", async () => {
    const s = stubFetch({ "/api/me": meFixture(), "/api/alerts/summary": summary, "/api/alerts/al-001/status": { ok: true }, "/api/alerts/al-001": env(alertDetail()), "/api/alerts": list() });
    renderWithApp(<Alerts />, { route: "/security/alerts/al-001", path: "/security/alerts/*" });
    fireEvent.click(await screen.findByTestId("alert-dismiss"));
    const modal = await screen.findByTestId("triage-modal");
    expect(within(modal).getByTestId("triage-modal-confirm")).toBeDisabled();
    fireEvent.change(within(modal).getByTestId("triage-modal-reason"), { target: { value: "expected sandbox demo grant" } });
    fireEvent.click(within(modal).getByTestId("triage-modal-confirm"));
    await waitFor(() => expect(s.calls).toContain("POST /api/alerts/al-001/status"));
    expect(s.bodies[s.calls.indexOf("POST /api/alerts/al-001/status")]).toEqual({ status: "dismissed", note: "expected sandbox demo grant" });
  });

  it("viewers cannot triage and do not see the simulate button", async () => {
    stubFetch({ "/api/me": viewer, "/api/alerts/summary": summary, "/api/alerts/al-001": env(alertDetail()), "/api/alerts": list() });
    renderWithApp(<Alerts />, { route: "/security/alerts/al-001", path: "/security/alerts/*" });
    expect(await screen.findByTestId("alert-ack")).toBeDisabled();
    expect(screen.getByTestId("triage-blocker")).toHaveTextContent("security admin");
    expect(screen.queryByTestId("simulate-open")).not.toBeInTheDocument();
    expect(screen.queryByTestId("poller-run")).not.toBeInTheDocument();
  });

  it("simulate is disabled with the reason in dry_run mode", async () => {
    stubFetch({ "/api/me": meFixture({ execution_mode: "dry_run" }), "/api/alerts/summary": summary, "/api/alerts": list() });
    renderWithApp(<Alerts />, { route: "/security/alerts", path: "/security/alerts/*" });
    const btn = await screen.findByTestId("simulate-open");
    expect(btn).toBeDisabled();
    fireEvent.mouseEnter(btn.parentElement!.parentElement!);
    expect(await screen.findByTestId("simulate-disabled-reason")).toHaveTextContent("dry_run");
  });

  it("simulate runs the chosen sandbox scenario and explains the demo loop", async () => {
    const s = stubFetch({ "/api/me": meFixture(), "/api/alerts/summary": summary, "/api/alerts/simulate": { change: { privilege: "ALL_PRIVILEGES" }, executed_by: "app-sp", expected_alert_within_s: 120 }, "/api/alerts": list() });
    renderWithApp(<Alerts />, { route: "/security/alerts", path: "/security/alerts/*" });
    fireEvent.click(await screen.findByTestId("simulate-open"));
    const modal = await screen.findByTestId("simulate-modal");
    expect(within(modal).getByTestId("demo-loop")).toHaveTextContent("pending audit correlation");
    fireEvent.click(within(modal).getByLabelText(/ALL PRIVILEGES on the PII demo table/));
    fireEvent.click(within(modal).getByTestId("simulate-run"));
    expect(await within(modal).findByTestId("simulate-result")).toHaveTextContent("critical alert is expected within");
    expect(s.bodies[s.calls.indexOf("POST /api/alerts/simulate")]).toEqual({ scenario: "uc_all_privileges_grant" });
  });

  it("highlights alerts that arrive on a later poll", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let items = [alert()];
    stubFetch({ "/api/me": meFixture(), "/api/alerts/summary": summary, "/api/alerts": () => list(items) });
    renderWithApp(<Alerts />, { route: "/security/alerts", path: "/security/alerts/*" });
    await screen.findByTestId("alerts-table");
    expect(screen.queryByTestId("new-alert")).not.toBeInTheDocument();
    items = [alert({ alert_id: "al-new", title: "ALL PRIVILEGES granted", severity: "critical" }), alert()];
    await act(async () => { await vi.advanceTimersByTimeAsync(15_500); });
    expect(await screen.findByTestId("new-alerts-banner")).toHaveTextContent("1 new alert arrived");
    expect(screen.getAllByTestId("new-alert")).toHaveLength(1);
  });

  it("empty and not-yet-available states", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/alerts": env({ items: [], total: 0 }) });
    const { unmount } = renderWithApp(<Alerts />, { route: "/security/alerts", path: "/security/alerts/*" });
    expect(await screen.findByText("No alerts match")).toBeInTheDocument();
    expect(screen.getByTestId("poller-chip")).toHaveAttribute("data-state", "unknown");
    unmount();
    stubFetch({ "/api/me": meFixture() });
    renderWithApp(<Alerts />, { route: "/security/alerts", path: "/security/alerts/*" });
    expect(await screen.findByText("Alerts: not available yet")).toBeInTheDocument();
  });
});
