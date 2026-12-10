import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import SecurityOverview from "./SecurityOverview";
import { overview } from "./testFixtures";

const viewer = meFixture({ roles: ["viewer"], is_platform_admin: false, admin_source: null });

describe("Security overview", () => {
  it("renders posture, alerts, admins (account unknown), risk tiles, top findings and coverage", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/security/overview": env(overview()) });
    renderWithApp(<SecurityOverview />);
    expect(await screen.findByTestId("posture-ring")).toHaveAttribute("data-score", "62");
    expect(screen.getByTestId("posture-grade")).toHaveTextContent("C");
    expect(screen.getByTestId("sev-row-critical")).toHaveTextContent("2");
    expect(screen.getByTestId("sev-row-critical")).toHaveAttribute("href", "/security/alerts?severity=critical");
    expect(screen.getByTestId("admins-workspace-admins")).toHaveTextContent("12");
    expect(screen.getByTestId("admins-account-admins")).toHaveTextContent("unknown");
    expect(screen.getByTestId("account-admins-note")).toHaveTextContent("integration required: account-level service principal");
    const tiles = screen.getByTestId("risk-tiles");
    expect(within(tiles).getByText("Dormant privileged").closest("a")).toHaveAttribute("href", "/security/privileged?dormant=1");
    expect(within(tiles).getByText("SoD violations").closest("a")).toHaveAttribute("href", "/security/findings?tab=sod");
    const top = screen.getAllByTestId("top-finding");
    expect(top).toHaveLength(2);
    expect(within(top[0]).getByTestId("remediate-button")).toHaveAttribute("data-action", "uc_revoke");
    expect(within(top[1]).getByTestId("remediate-button")).toHaveAttribute("data-action", "submit_for_review");
    expect(within(top[0]).getByTestId("permission-path")).toBeInTheDocument();
    expect(screen.getAllByTestId("coverage-row")).toHaveLength(2);
    expect(screen.getByTestId("fresh-snapshot")).toBeInTheDocument();
    expect(screen.getByTestId("source-pill")).toHaveAttribute("data-source", "lakebase");
  });

  it("labels a degraded synthetic read", async () => {
    stubFetch({ "/api/me": viewer, "/api/security/overview": env(overview(), "synthetic", "lakebase: timeout") });
    renderWithApp(<SecurityOverview />);
    expect(await screen.findByTestId("source-pill")).toHaveAttribute("data-source", "synthetic");
  });

  it("says not available yet when the endpoint is missing, and shows an error with retry on failure", async () => {
    stubFetch({ "/api/me": viewer });
    const { unmount } = renderWithApp(<SecurityOverview />);
    expect(await screen.findByText("Security overview: not available yet")).toBeInTheDocument();
    unmount();
    stubFetch({ "/api/me": viewer, "/api/security/overview": { __status: 500, __body: { detail: "boom", code: "internal" } } });
    renderWithApp(<SecurityOverview />);
    expect(await screen.findByTestId("error-state")).toHaveTextContent("boom");
    fireEvent.click(screen.getByText("Retry"));
  });

  it("lets a viewer open the remediation plan but not submit it", async () => {
    stubFetch({ "/api/me": viewer, "/api/security/overview": env(overview()), "/api/remediation/preview": { plan: { calls: [], rollback: [], cli: [], blast_radius: null, risk: "high", mode: "dry_run", scope_reason: "not sandbox" } } });
    renderWithApp(<SecurityOverview />);
    const top = await screen.findAllByTestId("top-finding");
    fireEvent.click(within(top[0]).getByTestId("remediate-button"));
    expect(await screen.findByTestId("remediation-blocker")).toBeInTheDocument();
    expect(screen.getByTestId("remediation-submit")).toBeDisabled();
  });
});
