import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { detailFixture, requestFixture } from "../../components/remediation/testFixtures";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Remediation from "./Remediation";

const approverMe = meFixture({ email: "alex@example.com", roles: ["approver"], is_platform_admin: false, admin_source: null });
const viewer = meFixture({ roles: ["viewer"], is_platform_admin: false, admin_source: null });

describe("Remediation queue", () => {
  it("approvers land on 'awaiting my approval' (awaiting_me=true) and a row opens the request drawer", async () => {
    const req = requestFixture();
    const s = stubFetch({
      "/api/me": approverMe,
      "/api/remediation/requests/req0001": env(detailFixture(req)),
      "/api/remediation/requests": env({ items: [req], total: 1, facets: { status: { pending_approval: 1 } } }),
    });
    renderWithApp(<Remediation />, { route: "/remediation", path: "/remediation/*" });
    await waitFor(() => expect(s.calls.some((c) => c.includes("/api/remediation/requests?") && c.includes("awaiting_me=true"))).toBe(true));
    const table = await screen.findByTestId("requests-table");
    const row = within(table).getAllByTestId("data-row")[0];
    expect(row).toHaveTextContent("Revoke Unity Catalog privilege");
    expect(row).toHaveTextContent("DRY-RUN");
    fireEvent.click(row);
    expect(await screen.findByTestId("request-drawer")).toBeInTheDocument();
    expect(await screen.findByTestId("req-approve")).toBeInTheDocument();
  });

  it("deep link /remediation/<id> opens the drawer; viewers start on 'my requests'", async () => {
    const req = requestFixture();
    const s = stubFetch({ "/api/me": viewer, "/api/remediation/requests/req0001": env(detailFixture(req, { can: { approve: false, reject: false, cancel: false, execute: false, rollback: false } })), "/api/remediation/requests": env({ items: [], total: 0 }) });
    renderWithApp(<Remediation />, { route: "/remediation/req0001", path: "/remediation/*" });
    expect(await screen.findByTestId("request-drawer")).toBeInTheDocument();
    expect(await screen.findByTestId("req-no-actions")).toBeInTheDocument();
    await waitFor(() => expect(s.calls.some((c) => c.includes("mine=true"))).toBe(true));
    expect(screen.getByTestId("tab-awaiting")).toBeDisabled();
  });

  it("reviews tab lists review items and closes one with an outcome", async () => {
    const s = stubFetch({
      "/api/me": meFixture(),
      "/api/remediation/reviews/rv1/close": { ok: true },
      "/api/remediation/reviews": env({ items: [{ review_id: "rv1", subject_type: "finding", subject_id: "f1", queue: "security", note: "check with owner", opened_by: "pat@example.com", opened_at: "2026-12-08T00:00:00Z", status: "open" }] }),
    });
    renderWithApp(<Remediation />, { route: "/remediation?tab=reviews", path: "/remediation/*" });
    const t = await screen.findByTestId("reviews-table");
    expect(within(t).getByRole("link", { name: "f1" })).toHaveAttribute("href", "/security/findings/f1");
    fireEvent.click(within(t).getByTestId("review-close"));
    const modal = await screen.findByTestId("review-close-modal");
    fireEvent.change(within(modal).getByTestId("review-close-modal-reason"), { target: { value: "owner confirmed need" } });
    fireEvent.click(within(modal).getByTestId("review-close-modal-confirm"));
    await waitFor(() => expect(s.calls).toContain("POST /api/remediation/reviews/rv1/close"));
    expect(s.bodies[s.calls.indexOf("POST /api/remediation/reviews/rv1/close")]).toEqual({ outcome: "accepted", note: "owner confirmed need" });
  });

  it("empty and unavailable states", async () => {
    stubFetch({ "/api/me": meFixture() });
    renderWithApp(<Remediation />, { route: "/remediation", path: "/remediation/*" });
    expect(await screen.findByText("Remediation requests: not available yet")).toBeInTheDocument();
  });
});
