import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import { RemediateButton } from "./RemediateButton";
import { RequestDrawer } from "./RequestDrawer";
import { detailFixture, dryPlan, livePlan, requestFixture } from "./testFixtures";
import type { RemediationRequest } from "./types";

const secAdmin = meFixture({ email: "pat.sec@example.com", roles: ["security_admin", "viewer"], is_platform_admin: false, admin_source: null });

describe("RemediateButton + RemediationDrawer", () => {
  const params = { securable_type: "TABLE", securable_full_name: "main.sales.orders", principal: "users", privileges: ["SELECT"] };

  it("previews the plan with a DRY-RUN banner + scope reason, requires a reason and creates the request", async () => {
    const s = stubFetch({
      "/api/me": secAdmin,
      "/api/remediation/preview": { plan: dryPlan },
      "/api/remediation/requests": requestFixture(),
    });
    renderWithApp(<RemediateButton origin_type="finding" origin_id="f123" action_type="uc_revoke" params={params} />);
    fireEvent.click(await screen.findByTestId("remediate-button"));
    const drawer = await screen.findByTestId("remediation-drawer");
    const banner = await within(drawer).findByTestId("mode-banner");
    expect(banner).toHaveAttribute("data-mode", "dry_run");
    expect(banner).toHaveTextContent("DRY-RUN — no change will be made");
    expect(within(drawer).getByTestId("scope-reason")).toHaveTextContent("not in the sandbox ownership ledger");
    expect(within(drawer).getAllByTestId("plan-call")[0]).toHaveTextContent("PATCH/api/2.1/unity-catalog/permissions/table/main.sales.orders");
    expect(within(drawer).getByTestId("plan-rollback")).toBeInTheDocument();
    expect(within(drawer).getByTestId("plan-cli")).toHaveTextContent("databricks grants update");
    expect(within(drawer).getByTestId("blast-radius")).toHaveTextContent("812");
    expect(within(drawer).getByTestId("approval-hint")).toHaveTextContent("second approver");
    const submit = within(drawer).getByTestId("remediation-submit");
    expect(submit).toBeDisabled();
    fireEvent.change(within(drawer).getByTestId("remediation-reason"), { target: { value: "short" } });
    expect(submit).toBeDisabled();
    fireEvent.change(within(drawer).getByTestId("remediation-reason"), { target: { value: "users must not read orders directly" } });
    expect(submit).toBeEnabled();
    fireEvent.click(submit);
    expect(await within(drawer).findByTestId("request-created")).toHaveTextContent("Nothing has been changed yet");
    const i = s.calls.findIndex((c) => c === "POST /api/remediation/requests");
    expect(s.bodies[i]).toEqual({ origin_type: "finding", origin_id: "f123", action_type: "uc_revoke", params, reason: "users must not read orders directly" });
    const pi = s.calls.findIndex((c) => c === "POST /api/remediation/preview");
    expect(s.bodies[pi]).toEqual({ action_type: "uc_revoke", params });
  });

  it("shows the LIVE banner for sandbox targets", async () => {
    stubFetch({ "/api/me": secAdmin, "/api/remediation/preview": { plan: livePlan } });
    renderWithApp(<RemediateButton origin_type="alert" origin_id="a1" action_type="uc_revoke" params={params} mode="live" />);
    expect(screen.getByTestId("remediate-button")).toHaveTextContent("LIVE");
    fireEvent.click(screen.getByTestId("remediate-button"));
    const banner = await screen.findByTestId("mode-banner");
    expect(banner).toHaveAttribute("data-mode", "live");
    expect(banner).toHaveTextContent("LIVE — this will change a sandbox object");
  });

  it("lets a viewer read the plan but not create the request", async () => {
    stubFetch({ "/api/me": meFixture({ roles: ["viewer"], is_platform_admin: false, admin_source: null }), "/api/remediation/preview": { plan: dryPlan } });
    renderWithApp(<RemediateButton origin_type="finding" origin_id="f1" action_type="uc_revoke" params={params} />);
    fireEvent.click(await screen.findByTestId("remediate-button"));
    await screen.findByTestId("plan-view");
    expect(screen.getByTestId("remediation-blocker")).toHaveTextContent("security admin");
    expect(screen.getByTestId("remediation-submit")).toBeDisabled();
  });

  it("says the service is not available yet when the preview endpoint 404s", async () => {
    stubFetch({ "/api/me": secAdmin });
    renderWithApp(<RemediateButton origin_type="finding" origin_id="f1" action_type="uc_revoke" params={params} />);
    fireEvent.click(await screen.findByTestId("remediate-button"));
    expect(await screen.findByText("Remediation service not available yet")).toBeInTheDocument();
    expect(screen.getByTestId("remediation-submit")).toBeDisabled();
  });

  it("surfaces a 409 one-active-request conflict with a link to the existing request", async () => {
    stubFetch({
      "/api/me": secAdmin, "/api/remediation/preview": { plan: dryPlan },
      "/api/remediation/requests": { __status: 409, __body: { detail: "An active request already exists for this target", code: "conflict", request_id: "req0099" } },
    });
    renderWithApp(<RemediateButton origin_type="finding" origin_id="f1" action_type="uc_revoke" params={params} />);
    fireEvent.click(await screen.findByTestId("remediate-button"));
    await screen.findByTestId("plan-view");
    fireEvent.change(screen.getByTestId("remediation-reason"), { target: { value: "remove broad read access" } });
    fireEvent.click(screen.getByTestId("remediation-submit"));
    expect(await screen.findByTestId("remediation-error")).toHaveTextContent("An active request already exists");
    expect(screen.getByText("Open the existing request")).toBeInTheDocument();
  });
});

describe("RequestDrawer", () => {
  it("shows the approval rule and audit entries, and approves with a reason", async () => {
    const req = requestFixture();
    const s = stubFetch({
      "/api/me": meFixture({ email: "alex.approver@example.com", roles: ["approver"], is_platform_admin: false, admin_source: null }),
      "/api/remediation/requests/req0001": env(detailFixture(req)),
      "/api/remediation/requests/req0001/approve": { ...req, status: "approved" },
    });
    renderWithApp(<RequestDrawer requestId="req0001" onClose={() => {}} />);
    const drawer = await screen.findByTestId("request-drawer");
    await within(drawer).findByTestId("approval-rule");
    expect(within(drawer).getByTestId("approval-rule")).toHaveTextContent("1 approval required");
    expect(within(drawer).getByTestId("approval-rule")).toHaveTextContent("Approver must differ from the requester");
    expect(within(drawer).getByTestId("request-audit")).toHaveTextContent("#41 request.create");
    expect(within(drawer).getByTestId("mode-banner")).toHaveAttribute("data-mode", "dry_run");
    expect(within(drawer).queryByTestId("req-break-glass")).not.toBeInTheDocument();
    fireEvent.click(within(drawer).getByTestId("req-approve"));
    const modal = await screen.findByTestId("approve-modal");
    expect(within(modal).getByTestId("approve-modal-confirm")).toBeDisabled();
    fireEvent.change(within(modal).getByTestId("approve-modal-reason"), { target: { value: "verified with data owner" } });
    fireEvent.click(within(modal).getByTestId("approve-modal-confirm"));
    await waitFor(() => expect(s.calls).toContain("POST /api/remediation/requests/req0001/approve"));
    const i = s.calls.indexOf("POST /api/remediation/requests/req0001/approve");
    expect(s.bodies[i]).toEqual({ reason: "verified with data owner", break_glass: false });
  });

  it("break-glass needs a justification of at least 20 characters", async () => {
    const req = requestFixture({ risk: "medium", requested_by: "pat.sec@example.com" });
    const s = stubFetch({
      "/api/me": secAdmin,
      "/api/remediation/requests/req0001": env(detailFixture(req, {
        can: { approve: false, reject: false, cancel: true, execute: false, rollback: false },
        approval_rule: { approvals_required: 1, allow_break_glass: true, allow_self: false, satisfied: false },
      })),
      "/api/remediation/requests/req0001/approve": { ...req, status: "approved" },
    });
    renderWithApp(<RequestDrawer requestId="req0001" onClose={() => {}} />);
    fireEvent.click(await screen.findByTestId("req-break-glass"));
    const modal = await screen.findByTestId("break-glass-modal");
    const confirm = within(modal).getByTestId("break-glass-modal-confirm");
    fireEvent.change(within(modal).getByTestId("break-glass-modal-reason"), { target: { value: "urgent fix needed" } });
    expect(confirm).toBeDisabled();
    expect(modal).toHaveTextContent("At least 20 characters (17)");
    fireEvent.change(within(modal).getByTestId("break-glass-modal-reason"), { target: { value: "active PII exposure; approver on leave" } });
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);
    await waitFor(() => expect(s.calls).toContain("POST /api/remediation/requests/req0001/approve"));
    expect(s.bodies[s.calls.indexOf("POST /api/remediation/requests/req0001/approve")]).toEqual({ reason: "active PII exposure; approver on leave", break_glass: true });
  });

  it("executes only after execute/preview + the typed confirm word, then labels a dry-run honestly", async () => {
    const approved = requestFixture({ status: "approved" });
    const executed = requestFixture({ status: "executed", executed_at: "2026-12-09T06:00:00Z", result: { would_execute: dryPlan.calls } });
    let state: RemediationRequest = approved;
    const s = stubFetch({
      "/api/me": secAdmin,
      "/api/remediation/requests/req0001": () => env(detailFixture(state, { can: { approve: false, reject: false, cancel: true, execute: true, rollback: false } })),
      "/api/remediation/requests/req0001/execute/preview": { plan: dryPlan, token: "tok.abc", expires_at: new Date(Date.now() + 600_000).toISOString(), mode: "dry_run" },
      "/api/remediation/requests/req0001/execute": () => { state = executed; return executed; },
    });
    renderWithApp(<RequestDrawer requestId="req0001" onClose={() => {}} />);
    fireEvent.click(await screen.findByTestId("req-execute"));
    const modal = await screen.findByTestId("execute-modal");
    expect(within(modal).getByTestId("execute-mode-banner")).toHaveAttribute("data-mode", "dry_run");
    expect(within(modal).getByTestId("token-expiry")).toHaveTextContent("expires in");
    const confirm = within(modal).getByTestId("execute-confirm");
    expect(confirm).toHaveTextContent("Record dry-run");
    expect(confirm).toBeDisabled();
    fireEvent.change(within(modal).getByTestId("execute-typed"), { target: { value: "revoke" } });
    expect(confirm).toBeDisabled();
    fireEvent.change(within(modal).getByTestId("execute-typed"), { target: { value: "REVOKE" } });
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);
    await waitFor(() => expect(s.calls).toContain("POST /api/remediation/requests/req0001/execute"));
    expect(s.bodies[s.calls.indexOf("POST /api/remediation/requests/req0001/execute")]).toEqual({ token: "tok.abc" });
    const banner = await screen.findByTestId("result-banner");
    expect(banner).toHaveAttribute("data-result", "dry_run");
    expect(banner).toHaveTextContent("Dry-run — no change made");
  });

  it("rollback creates a new governed request and switches to it", async () => {
    const executed = requestFixture({ status: "executed", mode: "live", plan: livePlan, executed_at: "2026-12-09T06:00:00Z" });
    const rb = requestFixture({ request_id: "req0002", action_type: "uc_grant", origin_type: "rollback", origin_id: "req0001", rollback_of: "req0001", status: "pending_approval", mode: "live" });
    const s = stubFetch({
      "/api/me": secAdmin,
      "/api/remediation/requests/req0001": env(detailFixture(executed, { can: { approve: false, reject: false, cancel: false, execute: false, rollback: true } })),
      "/api/remediation/requests/req0002": env(detailFixture(rb)),
      "/api/remediation/requests/req0001/rollback": rb,
    });
    renderWithApp(<RequestDrawer requestId="req0001" onClose={() => {}} />);
    expect(await screen.findByTestId("result-banner")).toHaveTextContent("Executed LIVE on the sandbox object");
    fireEvent.click(screen.getByTestId("req-rollback"));
    const modal = await screen.findByTestId("rollback-modal");
    fireEvent.change(within(modal).getByTestId("rollback-modal-reason"), { target: { value: "grant was legitimate" } });
    fireEvent.click(within(modal).getByTestId("rollback-modal-confirm"));
    expect(await screen.findByTestId("request-notice")).toHaveTextContent("Rollback request req0002 created");
    await waitFor(() => expect(s.calls).toContain("GET /api/remediation/requests/req0002"));
  });

  it("explains a missing backend instead of blanking", async () => {
    stubFetch({ "/api/me": secAdmin });
    renderWithApp(<RequestDrawer requestId="nope" onClose={() => {}} />);
    expect(await screen.findByText("Request not available")).toBeInTheDocument();
  });
});
