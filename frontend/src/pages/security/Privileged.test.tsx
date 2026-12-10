import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Privileged from "./Privileged";
import { privileged } from "./testFixtures";

const data = env({ items: [privileged(), privileged({ priv_key: "p2", principal_key: "SP:etl", principal_type: "SERVICE_PRINCIPAL", principal_name: "nwh-etl-prod", privilege_kind: "MANAGE_GRANT", dormant_days: 2, granted_at: "2026-12-01T00:00:00Z", granted_by: "ava@example.com" })],
  total: 2, facets: { kind: { WORKSPACE_ADMIN: 1, MANAGE_GRANT: 1 } } });

describe("Privileged access", () => {
  it("lists privileged identities with path, granted (unknown when absent) and dormancy", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/security/privileged": data });
    renderWithApp(<Privileged />, { route: "/security/privileged" });
    const table = await screen.findByTestId("privileged-table");
    const rows = within(table).getAllByTestId("data-row");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("unknown (before audit window)");
    expect(rows[0]).toHaveTextContent("38 d");
    expect(within(rows[0]).getByTestId("permission-path")).toBeInTheDocument();
  });

  it("dormant filter goes to the API; bulk select starts a certification campaign with those principals", async () => {
    const s = stubFetch({ "/api/me": meFixture(), "/api/security/privileged": data, "/api/certifications": { campaign_id: "c9", name: "x", status: "draft" } });
    renderWithApp(<Privileged />, { route: "/security/privileged?dormant=1" });
    await screen.findByTestId("privileged-table");
    expect(s.calls.some((c) => c.includes("/api/security/privileged?dormant=true"))).toBe(true);
    expect(screen.getByTestId("start-campaign")).toBeDisabled();
    fireEvent.click(screen.getAllByTestId("priv-select")[0]);
    fireEvent.click(screen.getByTestId("start-campaign"));
    const modal = await screen.findByTestId("create-campaign-modal");
    expect(within(modal).getByTestId("scope-principals")).toHaveTextContent("USER:ethan@example.com");
    fireEvent.click(within(modal).getByTestId("create-campaign-submit"));
    await waitFor(() => expect(s.calls).toContain("POST /api/certifications"));
    const body = s.bodies[s.calls.indexOf("POST /api/certifications")] as { scope: Record<string, unknown> };
    expect(body.scope).toEqual({ privileged_only: true, principal_keys: ["USER:ethan@example.com"] });
  });

  it("viewers cannot start a campaign", async () => {
    stubFetch({ "/api/me": meFixture({ roles: ["viewer"], is_platform_admin: false, admin_source: null }), "/api/security/privileged": data });
    renderWithApp(<Privileged />, { route: "/security/privileged" });
    await screen.findByTestId("privileged-table");
    fireEvent.click(screen.getAllByTestId("priv-select")[0]);
    expect(screen.getByTestId("start-campaign")).toBeDisabled();
  });
});
