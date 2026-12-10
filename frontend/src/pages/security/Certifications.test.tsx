import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Certifications from "./Certifications";
import { campaignDetail } from "./testFixtures";

describe("Certifications", () => {
  it("lists campaigns with progress and opens the scope builder", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/certifications": env({ items: [{ ...campaignDetail().campaign, progress: campaignDetail().progress }], total: 1 }) });
    renderWithApp(<Certifications />, { route: "/security/certifications", path: "/security/certifications/*" });
    const t = await screen.findByTestId("campaigns-table");
    expect(t).toHaveTextContent("Q4 privileged review");
    expect(within(t).getByTestId("campaign-progress")).toHaveTextContent("1/2");
    fireEvent.click(screen.getByTestId("new-campaign"));
    const modal = await screen.findByTestId("create-campaign-modal");
    expect(within(modal).getByTestId("create-campaign-submit")).toBeDisabled();
    expect(within(modal).getByTestId("scope-builder")).toHaveTextContent("Choose at least one scope criterion");
  });

  it("a revoke decision posts and shows the created remediation request", async () => {
    const s = stubFetch({
      "/api/me": meFixture(),
      "/api/certifications/c1/items/i1/decide": { ...campaignDetail().items[0], decision: "revoke", request_id: "req-77" },
      "/api/certifications/c1": env(campaignDetail()),
    });
    renderWithApp(<Certifications />, { route: "/security/certifications/c1", path: "/security/certifications/*" });
    const items = await screen.findByTestId("items-table");
    fireEvent.click(within(items).getByTestId("decide-revoke"));
    const modal = await screen.findByTestId("decide-modal");
    fireEvent.change(within(modal).getByTestId("decide-modal-reason"), { target: { value: "left the platform team" } });
    fireEvent.click(within(modal).getByTestId("decide-modal-confirm"));
    await waitFor(() => expect(s.calls).toContain("POST /api/certifications/c1/items/i1/decide"));
    expect(s.bodies[s.calls.indexOf("POST /api/certifications/c1/items/i1/decide")]).toEqual({ decision: "revoke", comment: "left the platform team" });
    const notice = await screen.findByTestId("decide-notice");
    expect(notice).toHaveTextContent("nothing has changed on the platform yet");
    expect(within(notice).getByTestId("request-link")).toHaveTextContent("req-77");
  });

  it("bulk decide sends the selected ids", async () => {
    const s = stubFetch({ "/api/me": meFixture(), "/api/certifications/c1/bulk-decide": { items: [] }, "/api/certifications/c1": env(campaignDetail()) });
    renderWithApp(<Certifications />, { route: "/security/certifications/c1", path: "/security/certifications/*" });
    await screen.findByTestId("items-table");
    fireEvent.click(screen.getByTestId("select-all"));
    fireEvent.click(await screen.findByTestId("bulk-keep"));
    fireEvent.click(within(await screen.findByTestId("decide-modal")).getByTestId("decide-modal-confirm"));
    await waitFor(() => expect(s.calls).toContain("POST /api/certifications/c1/bulk-decide"));
    expect(s.bodies[s.calls.indexOf("POST /api/certifications/c1/bulk-decide")]).toEqual({ item_ids: ["i1"], decision: "keep", comment: "" });
  });

  it("a draft campaign must be activated before decisions; 404 degrades", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/certifications/c1": env(campaignDetail("draft")) });
    const { unmount } = renderWithApp(<Certifications />, { route: "/security/certifications/c1", path: "/security/certifications/*" });
    await screen.findByTestId("items-table");
    expect(screen.queryByTestId("decide-revoke")).not.toBeInTheDocument();
    expect(screen.getByTestId("campaign-activate")).toBeEnabled();
    unmount();
    stubFetch({ "/api/me": meFixture() });
    renderWithApp(<Certifications />, { route: "/security/certifications", path: "/security/certifications/*" });
    expect(await screen.findByText("Certification campaigns: not available yet")).toBeInTheDocument();
  });
});
