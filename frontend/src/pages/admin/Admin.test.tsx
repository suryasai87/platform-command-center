import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Admin from "./Admin";

const ROLES = env({ items: [
  { email: "pat.admin@example.com", role: "platform_admin", source: "deployer", granted_by: null, granted_at: null, reason: "deployment", removable: false },
  { email: "sam.sec@example.com", role: "security_admin", source: "granted", granted_by: "pat.admin@example.com", granted_at: "2026-12-01T10:00:00Z", reason: "on-call", removable: true },
  { email: "lee.admin@example.com", role: "platform_admin", source: "granted", granted_by: "pat.admin@example.com", granted_at: "2026-12-02T10:00:00Z", reason: "backup admin", removable: true },
] });
const live = <T,>(data: T) => ({ source: "live", as_of: "2026-12-09T06:00:00Z", degraded_reason: null, data });
const usersFor = (q: string) => live({ items: q.startsWith("ava")
  ? [{ email: "ava.chen@example.com", display_name: "Ava Chen", source: "scim", is_workspace_user: true }]
  : [] });

function adminRoutes(extra: Record<string, unknown> = {}) {
  return {
    "/api/me": meFixture(),
    "/api/admin/roles": ROLES,
    "/api/admin/users": (url: string) => usersFor(new URL(url, "http://x").searchParams.get("q") ?? ""),
    ...extra,
  };
}

describe("Admin — gating", () => {
  it("a viewer sees a read-only notice and no tabs", async () => {
    stubFetch({ "/api/me": meFixture({ email: "v@example.com", roles: ["viewer"], is_platform_admin: false, admin_source: null }) });
    renderWithApp(<Admin />, { route: "/admin" });
    expect(await screen.findByTestId("admin-readonly")).toHaveTextContent("Admin is for platform admins");
    expect(screen.getByTestId("admin-readonly")).toHaveTextContent("v@example.com");
    expect(screen.queryByTestId("admin-tabs")).not.toBeInTheDocument();
  });

  it("a security admin sees only the watch list and jobs", async () => {
    stubFetch({ "/api/me": meFixture({ roles: ["security_admin", "viewer"], is_platform_admin: false, admin_source: null }), "/api/admin/watchlist": env({ items: [] }) });
    renderWithApp(<Admin />, { route: "/admin" });
    const tabs = await screen.findByTestId("admin-tabs");
    expect(within(tabs).getAllByRole("tab").map((t) => t.textContent)).toEqual(["Watch list", "Jobs"]);
    expect(screen.getByTestId("admin-partial-notice")).toBeInTheDocument();
    expect(await screen.findByTestId("watch-form")).toBeInTheDocument();
  });

  it("deep-links a tab with ?tab=", async () => {
    stubFetch(adminRoutes({ "/api/admin/notification-channels": env({ items: [] }) }));
    renderWithApp(<Admin />, { route: "/admin?tab=channels" });
    expect(await screen.findByTestId("channel-email")).toHaveTextContent("integration required");
    expect(screen.getByTestId("channel-in_app")).toHaveTextContent("always on");
    expect(screen.getByTestId("channel-slack_webhook")).toHaveTextContent("not available — integration required");
  });
});

describe("Admin — App roles", () => {
  it("lists grants with their source; deployment admins are locked", async () => {
    stubFetch(adminRoutes());
    renderWithApp(<Admin />, { route: "/admin" });
    const tab = await screen.findByTestId("roles-tab");
    await waitFor(() => expect(tab).toHaveTextContent("sam.sec@example.com"));
    expect(tab).toHaveTextContent("Deployer (automatic)");
    expect(tab).toHaveTextContent("Granted by pat.admin@example.com");
    expect(screen.queryByTestId("revoke-pat.admin@example.com-platform_admin")).not.toBeInTheDocument();
    expect(screen.getByTestId("revoke-sam.sec@example.com-security_admin")).toBeInTheDocument();
  });

  it("requires a reason before granting, then posts the grant and confirms with a toast", async () => {
    const { calls, bodies } = stubFetch(adminRoutes({ "/api/admin/roles": (url: string, init?: RequestInit) => (init?.method === "POST"
      ? { email: "ava.chen@example.com", role: "approver" } : ROLES) }));
    renderWithApp(<Admin />, { route: "/admin" });
    const form = await screen.findByTestId("grant-form");
    fireEvent.change(within(form).getByTestId("user-picker"), { target: { value: "ava.chen@example.com" } });
    fireEvent.change(within(form).getByTestId("role-select"), { target: { value: "approver" } });
    fireEvent.click(within(form).getByTestId("grant-submit"));
    expect(await within(form).findByText("A reason is required (at least 3 characters).")).toBeInTheDocument();
    expect(calls.filter((c) => c.startsWith("POST"))).toHaveLength(0);

    fireEvent.change(within(form).getByTestId("grant-reason"), { target: { value: "joins the approver rota" } });
    fireEvent.click(within(form).getByTestId("grant-submit"));
    await waitFor(() => expect(calls).toContain("POST /api/admin/roles"));
    const i = calls.indexOf("POST /api/admin/roles");
    expect(bodies[i]).toEqual({ email: "ava.chen@example.com", role: "approver", reason: "joins the approver rota" });
    expect(await screen.findByTestId("toast")).toHaveTextContent("Granted Approver to ava.chen@example.com");
  });

  it("debounces the user picker (300 ms), lists matches and flags an email that is not a workspace user yet", async () => {
    const { calls } = stubFetch(adminRoutes());
    renderWithApp(<Admin />, { route: "/admin" });
    const picker = await screen.findByTestId("user-picker");
    fireEvent.change(picker, { target: { value: "a" } });
    fireEvent.change(picker, { target: { value: "av" } });
    fireEvent.change(picker, { target: { value: "ava" } });
    expect(calls.filter((c) => c.includes("/api/admin/users"))).toHaveLength(0);
    await act(async () => { await new Promise((r) => setTimeout(r, 150)); });
    expect(calls.filter((c) => c.includes("/api/admin/users"))).toHaveLength(0);
    const results = await screen.findByTestId("user-picker-results");
    const searches = calls.filter((c) => c.includes("/api/admin/users"));
    expect(searches).toHaveLength(1);
    expect(searches[0]).toContain("q=ava");
    fireEvent.mouseDown(within(results).getByRole("option", { name: /Ava Chen/ }));
    expect(picker).toHaveValue("ava.chen@example.com");

    fireEvent.change(picker, { target: { value: "new.hire@example.com" } });
    expect(await screen.findByTestId("not-workspace-user", {}, { timeout: 2000 })).toHaveTextContent("Not a workspace user yet");
  });

  it("shows the API's 409 detail when a grant conflicts", async () => {
    stubFetch(adminRoutes({ "/api/admin/roles": (_u: string, init?: RequestInit) => (init?.method === "POST"
      ? { __status: 409, __body: { detail: "sam.sec@example.com already holds security_admin", code: "already_granted" } } : ROLES) }));
    renderWithApp(<Admin />, { route: "/admin" });
    const form = await screen.findByTestId("grant-form");
    fireEvent.change(within(form).getByTestId("user-picker"), { target: { value: "sam.sec@example.com" } });
    fireEvent.change(within(form).getByTestId("role-select"), { target: { value: "security_admin" } });
    fireEvent.change(within(form).getByTestId("grant-reason"), { target: { value: "again" } });
    fireEvent.click(within(form).getByTestId("grant-submit"));
    const err = await screen.findByTestId("grant-error");
    expect(err).toHaveTextContent("That person already holds this role.");
    expect(err).toHaveTextContent("sam.sec@example.com already holds security_admin");
    expect(err).toHaveTextContent("HTTP 409 · already_granted");
  });

  it.each([
    ["last_admin", "At least one platform admin must remain"],
    ["bootstrap_admin", "comes from the deployment (PCC_PLATFORM_ADMINS) and cannot be revoked"],
  ])("revoking surfaces the %s guard from the server", async (code, text) => {
    const { bodies, calls } = stubFetch(adminRoutes({ "/api/admin/roles": (_u: string, init?: RequestInit) => (init?.method === "DELETE"
      ? { __status: 409, __body: { detail: "refused", code } } : ROLES) }));
    renderWithApp(<Admin />, { route: "/admin" });
    fireEvent.click(await screen.findByTestId("revoke-lee.admin@example.com-platform_admin"));
    const modal = await screen.findByTestId("revoke-modal");
    expect(within(modal).getByTestId("revoke-modal-confirm")).toBeDisabled();
    fireEvent.change(within(modal).getByTestId("revoke-modal-reason"), { target: { value: "leaving the team" } });
    fireEvent.click(within(modal).getByTestId("revoke-modal-confirm"));
    expect(await within(modal).findByTestId("revoke-modal-error")).toHaveTextContent(text);
    expect(bodies[calls.indexOf("DELETE /api/admin/roles")]).toEqual({ email: "lee.admin@example.com", role: "platform_admin", reason: "leaving the team" });
  });
});

describe("Admin — policies, approval policy, jobs", () => {
  const POLICY = env({ items: [
    { key: "dormant_days", value: 30, updated_by: "pat.admin@example.com", updated_at: "2026-12-01T00:00:00Z", version: 3 },
    { key: "broad_grantees", value: ["account users", "users"], updated_by: null, updated_at: null, version: 1 },
  ] });

  it("validates JSON, sends the loaded version and offers a reload on a 409 version conflict", async () => {
    const { calls, bodies } = stubFetch(adminRoutes({ "/api/admin/policy": (_u: string, init?: RequestInit) => (init?.method === "PUT"
      ? { __status: 409, __body: { detail: "policy dormant_days is at version 4", code: "version_conflict" } } : POLICY) }));
    renderWithApp(<Admin />, { route: "/admin?tab=policies" });
    const editor = await screen.findByTestId("policy-editor-dormant_days");
    fireEvent.change(editor, { target: { value: "{ nope" } });
    expect(screen.getByTestId("policy-invalid-dormant_days")).toHaveTextContent("Invalid JSON");
    fireEvent.change(screen.getByTestId("policy-reason-dormant_days"), { target: { value: "tighter review" } });
    expect(screen.getByTestId("policy-save-dormant_days")).toBeDisabled();
    fireEvent.change(editor, { target: { value: "45" } });
    fireEvent.click(screen.getByTestId("policy-save-dormant_days"));
    const err = await screen.findByTestId("policy-error-dormant_days");
    expect(err).toHaveTextContent("Someone else changed this since you loaded it");
    expect(bodies[calls.indexOf("PUT /api/admin/policy/dormant_days")]).toEqual({ value: 45, version: 3, reason: "tighter review" });
    expect(within(err).getByTestId("policy-reload-dormant_days")).toBeInTheDocument();
  });

  it("edits an approval rule with a reason", async () => {
    const { calls, bodies } = stubFetch(adminRoutes({ "/api/admin/approval-policy": (_u: string, init?: RequestInit) => (init?.method === "PUT" ? { risk: "medium" }
      : env({ items: [{ risk: "medium", approvals_required: 1, allow_break_glass: true, allow_self: false }, { risk: "critical", approvals_required: 1, allow_break_glass: false, allow_self: false }] })) }));
    renderWithApp(<Admin />, { route: "/admin?tab=approval" });
    const row = await screen.findByTestId("approval-row-medium");
    expect(screen.getAllByTestId(/^approval-row-/).map((r) => r.getAttribute("data-testid"))).toEqual(["approval-row-critical", "approval-row-medium"]);
    fireEvent.change(within(row).getByLabelText("Approvals required for medium"), { target: { value: "2" } });
    fireEvent.click(within(row).getByTestId("approval-save-medium"));
    const modal = await screen.findByTestId("approval-modal");
    fireEvent.change(within(modal).getByTestId("approval-modal-reason"), { target: { value: "audit finding" } });
    fireEvent.click(within(modal).getByTestId("approval-modal-confirm"));
    await waitFor(() => expect(calls).toContain("PUT /api/admin/approval-policy/medium"));
    expect(bodies[calls.indexOf("PUT /api/admin/approval-policy/medium")]).toEqual({ approvals_required: 2, allow_break_glass: true, allow_self: false, reason: "audit finding" });
    expect(await screen.findByTestId("toast")).toHaveTextContent("medium-risk approval rule was saved");
  });

  it("reads job status from a live envelope and runs collect / audit only", async () => {
    const JOBS = live({ items: [
      { key: "setup", job_id: 1, name: "platform-command-center-setup", schedule: null, paused: null, last_run: { run_id: 10, state: "TERMINATED", result: "SUCCESS", started_at: "2026-12-08T00:00:00Z", duration_s: 300, url: "https://ws/run/10" } },
      { key: "collect", job_id: 2, name: "platform-command-center-collect", schedule: "0 0 */4 * * ?", paused: false, last_run: null },
      { key: "audit", job_id: 3, name: "platform-command-center-audit", schedule: "0 */30 * * * ?", paused: true, last_run: null },
      { key: "executor", job_id: 4, name: "platform-command-center-executor", schedule: null, paused: null, last_run: null },
    ] });
    const { calls } = stubFetch(adminRoutes({ "/api/admin/jobs": JOBS, "/api/admin/jobs/collect/run": { run_id: 777, url: "https://ws/run/777" } }));
    renderWithApp(<Admin />, { route: "/admin?tab=jobs" });
    expect(await screen.findByTestId("job-setup")).toHaveTextContent("SUCCESS");
    expect(screen.getByTestId("job-audit")).toHaveTextContent("paused");
    expect(screen.queryByTestId("run-setup")).not.toBeInTheDocument();
    expect(screen.queryByTestId("run-executor")).not.toBeInTheDocument();
    expect(screen.getByTestId("run-audit")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("run-collect"));
    const toast = await screen.findByTestId("toast");
    expect(toast).toHaveTextContent("platform-command-center-collect started (run 777)");
    expect(within(toast).getByRole("link", { name: /Open the run/ })).toHaveAttribute("href", "https://ws/run/777");
    expect(calls).toContain("POST /api/admin/jobs/collect/run");
    expect(screen.getAllByTestId("source-pill").some((p) => p.getAttribute("data-source") === "live")).toBe(true);
  });

  it("a job-run failure shows the API error on that job", async () => {
    stubFetch(adminRoutes({
      "/api/admin/jobs": live({ items: [{ key: "collect", job_id: 2, name: "collect", schedule: null, paused: false, last_run: null }] }),
      "/api/admin/jobs/collect/run": { __status: 503, __body: { detail: "the Jobs API is unreachable", code: "jobs_unavailable" } },
    }));
    renderWithApp(<Admin />, { route: "/admin?tab=jobs" });
    fireEvent.click(await screen.findByTestId("run-collect"));
    expect(await screen.findByTestId("run-error-collect")).toHaveTextContent("the Jobs API is unreachable");
  });
});
