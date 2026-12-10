import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import History from "./History";

const changes = env({ items: [
  { at: "2026-12-08T03:12:00Z", kind: "audit_event", change_kind: "GRANT", principal: "clinical-research", principal_key: "GROUP:clinical-research", securable_type: "TABLE", securable: "main.trials.visits", privileges: '["SELECT"]', actor: "priya@example.com", event_id: "e1", is_sensitive: false, is_sandbox: false },
  { at: "2026-12-07T17:00:00Z", kind: "snapshot_diff", change_type: "ADDED", principal: "contractor-bot", principal_key: "SP:c0", securable_type: "TABLE", securable: "main.platform_cc_sandbox.patients_pii_demo", privilege: "MANAGE", actor: null, change_id: "c1", is_sensitive: true, is_sandbox: true },
] });
const snaps = env({ items: [
  { snapshot_id: "20261208060000", collected_at: "2026-12-08T06:00:00Z", finished_at: null, duration_s: 380, counts: '{"principals":47,"uc_grants":83}', status: "ok", notes: null },
  { snapshot_id: "20261207180000", collected_at: "2026-12-07T18:00:00Z", finished_at: null, duration_s: 300, counts: '{"principals":46}', status: "partial", notes: null },
] }, "lakebase");

describe("History & diffs", () => {
  it("renders the merged change timeline with honest actor labels and passes filters", async () => {
    const s = stubFetch({ "/api/me": meFixture(), "/api/security/history/changes": changes });
    renderWithApp(<History />, { route: "/security/history?principal=GROUP%3Aclinical-research" });
    const t = await screen.findByTestId("changes-table");
    expect(within(t).getAllByTestId("data-row")).toHaveLength(2);
    expect(t).toHaveTextContent("not correlated");
    expect(t).toHaveTextContent("snapshot diff");
    expect(s.calls.some((c) => c.includes("principal=GROUP%3Aclinical-research"))).toBe(true);
    fireEvent.click(screen.getByText("sensitive only"));
    await waitFor(() => expect(s.calls.some((c) => c.includes("sensitive=true"))).toBe(true));
    expect(await screen.findByTestId("source-pill")).toHaveAttribute("data-source", "lakebase");
  });

  it("diffs the two latest snapshots", async () => {
    const s = stubFetch({ "/api/me": meFixture(), "/api/security/history/snapshots": snaps,
      "/api/security/history/diff": env({ added: 1, removed: 0, items: [{ change_type: "ADDED", domain: "uc_grant", principal_key: "SP:c0", securable: "x.y.z", privilege: "MANAGE" }] }, "warehouse") });
    renderWithApp(<History />, { route: "/security/history?tab=snapshots" });
    expect(await screen.findAllByTestId("snapshot-item")).toHaveLength(2);
    expect(await screen.findByTestId("diff-added")).toHaveTextContent("1");
    expect(screen.getByTestId("diff-table")).toHaveTextContent("MANAGE");
    expect(s.calls.some((c) => c.includes("from_snapshot=20261207180000&to_snapshot=20261208060000"))).toBe(true);
  });

  it("degrades when history endpoints are missing", async () => {
    stubFetch({ "/api/me": meFixture() });
    renderWithApp(<History />, { route: "/security/history" });
    expect(await screen.findByText("Privilege-change timeline: not available yet")).toBeInTheDocument();
  });
});
