import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import AccessExplorer from "./AccessExplorer";
import { accessRows, profile, securableAccess } from "./testFixtures";

const KEY = "USER:ava.chen@example.com";
const enc = encodeURIComponent(KEY);

describe("Access Explorer — by principal", () => {
  it("deep-links to a profile and renders effective access with a PermissionPath per row", async () => {
    const s = stubFetch({
      "/api/me": meFixture(),
      [`/api/security/principals/${enc}/access`]: env({ items: accessRows, total: 4, facets: { via: { direct: 2, group: 1, inherited: 1 }, securable_type: { TABLE: 2, SCHEMA: 1, sql_warehouse: 1 } } }),
      [`/api/security/principals/${enc}`]: env(profile()),
    });
    renderWithApp(<AccessExplorer />, { route: `/security/access?principal=${enc}` });
    const card = await screen.findByTestId("principal-profile");
    expect(card).toHaveTextContent("Ava Chen");
    expect(within(screen.getByTestId("admin-flags")).getByText(/unknown/)).toHaveTextContent("needs account API");
    expect(screen.getByTestId("principal-groups")).toHaveTextContent("nested · data-eng → all-analysts");
    expect(screen.getByTestId("principal-entitlements")).toHaveTextContent("allow-cluster-create · via admins");
    const table = await screen.findByTestId("access-table");
    const rows = within(table).getAllByTestId("data-row");
    expect(rows).toHaveLength(4);
    const path = within(rows[1]).getByTestId("permission-path");
    expect(within(path).getAllByTestId("path-step").map((x) => x.getAttribute("data-kind"))).toEqual(["principal", "group", "group", "grant"]);
    // direct UC grant → Revoke (uc_revoke); direct workspace ACL → ws_acl_remove; group + inherited explain where to revoke
    const revokes = within(table).getAllByTestId("access-revoke");
    expect(revokes.map((b) => b.getAttribute("data-action")).sort()).toEqual(["uc_revoke", "ws_acl_remove"]);
    const where = within(table).getAllByTestId("where-to-revoke");
    expect(where[0]).toHaveTextContent("revoke on group all-analysts");
    expect(within(where[0]).getByTestId("remove-from-group")).toHaveAttribute("data-action", "group_member_remove");
    fireEvent.mouseEnter(within(where[0]).getByText(/revoke on group/).parentElement!);
    expect(await screen.findByTestId("where-to-revoke-detail")).toHaveTextContent("Granted to group all-analysts (nested via data-eng)");
    expect(where[1]).toHaveTextContent("revoke on ancestor main");
    expect(s.calls.some((c) => c.startsWith(`GET /api/security/principals/${enc}/access`))).toBe(true);
  });

  it("filters effective access by via facet", async () => {
    stubFetch({
      "/api/me": meFixture(),
      [`/api/security/principals/${enc}/access`]: env({ items: accessRows, total: 4, facets: { via: { direct: 2, group: 1, inherited: 1 } } }),
      [`/api/security/principals/${enc}`]: env(profile()),
    });
    renderWithApp(<AccessExplorer />, { route: `/security/access?principal=${enc}` });
    const table = await screen.findByTestId("access-table");
    fireEvent.click(within(screen.getByTestId("via-facets")).getByText("inherited"));
    await waitFor(() => expect(within(table).getAllByTestId("data-row")).toHaveLength(1));
  });

  it("searches principals and picks one", async () => {
    const s = stubFetch({
      "/api/me": meFixture(),
      "/api/security/principals?": env({ items: [profile().principal], total: 1 }),
      [`/api/security/principals/${enc}/access`]: env({ items: [], total: 0 }),
      [`/api/security/principals/${enc}`]: env(profile()),
    });
    renderWithApp(<AccessExplorer />, { route: "/security/access" });
    fireEvent.change(screen.getByTestId("search-search-principals"), { target: { value: "ava" } });
    fireEvent.click(await screen.findByTestId("principal-result", {}, { timeout: 2000 }));
    expect(await screen.findByTestId("principal-profile")).toBeInTheDocument();
    expect(s.calls.some((c) => c.includes("/api/security/principals?q=ava"))).toBe(true);
  });

  it("degrades to not-available when the backend lacks the endpoint", async () => {
    stubFetch({ "/api/me": meFixture() });
    renderWithApp(<AccessExplorer />, { route: `/security/access?principal=${enc}` });
    expect(await screen.findByText("Principal profile: not available yet")).toBeInTheDocument();
  });
});

describe("Access Explorer — by object", () => {
  it("renders owners, direct + inherited grants, effective principals and findings", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/security/securables/access": env(securableAccess()) });
    renderWithApp(<AccessExplorer />, { route: "/security/access?securable=main.claims.members&type=TABLE" });
    expect(await screen.findByTestId("securable-view")).toBeInTheDocument();
    expect(screen.getByTestId("securable-card")).toHaveTextContent("pii");
    expect(within(screen.getByTestId("direct-table")).getByTestId("securable-revoke")).toHaveAttribute("data-action", "uc_revoke");
    expect(within(screen.getByTestId("inherited-table")).getByText(/applies to every child/)).toBeInTheDocument();
    expect(screen.getByTestId("effective-groups")).toHaveTextContent("8939");
    expect(within(screen.getByTestId("effective-groups")).getByTestId("permission-path")).toBeInTheDocument();
    expect(screen.getByTestId("securable-findings")).toHaveTextContent("PII table readable by account users");
  });
});
