import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Findings from "./Findings";
import { finding } from "./testFixtures";

const viewer = meFixture({ roles: ["viewer"], is_platform_admin: false, admin_source: null });
const list = env({ items: [finding(), finding({ finding_id: "f2", severity: "low", title: "Unused direct SELECT", rule_id: "SEC-UC-006", category: "LEAST_PRIVILEGE", is_sandbox: true })], total: 2,
  facets: { category: { SENSITIVE_EXPOSURE: 1, LEAST_PRIVILEGE: 1 }, severity: { critical: 1, low: 1 }, status: { open: 2 } } });

describe("Risk findings", () => {
  it("passes URL filters to the API and lists findings", async () => {
    const s = stubFetch({ "/api/me": meFixture(), "/api/security/findings": list });
    renderWithApp(<Findings />, { route: "/security/findings?category=SENSITIVE_EXPOSURE", path: "/security/findings/*" });
    const table = await screen.findByTestId("findings-table");
    expect(within(table).getAllByTestId("data-row")).toHaveLength(2);
    expect(s.calls.some((c) => c.includes("/api/security/findings?category=SENSITIVE_EXPOSURE"))).toBe(true);
  });

  it("drawer shows path, evidence, recommendation, controls and accepts risk with a reason + expiry", async () => {
    const s = stubFetch({
      "/api/me": meFixture(), "/api/security/findings/f1a2b3c4d5/state": { status: "accepted_risk" },
      "/api/security/findings/f1a2b3c4d5": env({ finding: finding(), state: finding().state, related: { alerts: [], requests: [] } }),
      "/api/security/findings": list,
    });
    renderWithApp(<Findings />, { route: "/security/findings/f1a2b3c4d5", path: "/security/findings/*" });
    const drawer = await screen.findByTestId("finding-drawer");
    await within(drawer).findByTestId("finding-path");
    expect(within(drawer).getAllByTestId("path-step")).toHaveLength(3);
    expect(within(drawer).getByTestId("finding-evidence")).toHaveTextContent("pii_columns");
    expect(within(drawer).getByTestId("finding-recommendation")).toHaveTextContent("dry-run — no change will be made");
    expect(within(drawer).getByTestId("finding-controls")).toHaveTextContent("HIPAA 164.308(a)(4)");
    expect(within(drawer).getByTestId("finding-remediate")).toHaveAttribute("data-action", "uc_revoke");
    fireEvent.click(within(drawer).getByTestId("finding-accept"));
    const modal = await screen.findByTestId("accept-modal");
    fireEvent.change(within(modal).getByTestId("accept-expires"), { target: { value: "2027-01-31" } });
    fireEvent.change(within(modal).getByTestId("accept-modal-reason"), { target: { value: "compensating control: row filter on members" } });
    fireEvent.click(within(modal).getByTestId("accept-modal-confirm"));
    await waitFor(() => expect(s.calls).toContain("POST /api/security/findings/f1a2b3c4d5/state"));
    expect(s.bodies[s.calls.indexOf("POST /api/security/findings/f1a2b3c4d5/state")]).toEqual({ status: "accepted_risk", note: "compensating control: row filter on members", expires_at: "2027-01-31T23:59:59.000Z" });
  });

  it("gates state changes for viewers", async () => {
    stubFetch({ "/api/me": viewer, "/api/security/findings/f1a2b3c4d5": env({ finding: finding(), state: null, related: {} }), "/api/security/findings": list });
    renderWithApp(<Findings />, { route: "/security/findings/f1a2b3c4d5", path: "/security/findings/*" });
    expect(await screen.findByTestId("finding-accept")).toBeDisabled();
    expect(screen.getByTestId("finding-fp")).toBeDisabled();
    expect(screen.getByTestId("finding-blocker")).toBeInTheDocument();
  });

  it("SoD tab lists violations; error and empty states render", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/security/sod": env({ items: [{ rule_id: "SOD-1", rule_name: "Workspace admin × metastore admin", severity: "high", principal_key: "USER:ava@example.com", principal_name: "Ava", capability_a: "WORKSPACE_ADMIN", source_a: "admins", capability_b: "METASTORE_ADMIN", source_b: "owner" }] }) });
    const { unmount } = renderWithApp(<Findings />, { route: "/security/findings?tab=sod", path: "/security/findings/*" });
    const t = await screen.findByTestId("sod-table");
    expect(t).toHaveTextContent("Workspace admin × metastore admin");
    expect(within(t).getByTestId("sod-review")).toHaveAttribute("data-action", "submit_for_review");
    unmount();
    stubFetch({ "/api/me": meFixture(), "/api/security/findings": { __status: 500, __body: { detail: "store down", code: "x" } } });
    const r2 = renderWithApp(<Findings />, { route: "/security/findings", path: "/security/findings/*" });
    expect(await screen.findByTestId("error-state")).toHaveTextContent("store down");
    r2.unmount();
    stubFetch({ "/api/me": meFixture(), "/api/security/findings": env({ items: [], total: 0 }) });
    renderWithApp(<Findings />, { route: "/security/findings", path: "/security/findings/*" });
    expect(await screen.findByText("No findings match")).toBeInTheDocument();
  });
});
