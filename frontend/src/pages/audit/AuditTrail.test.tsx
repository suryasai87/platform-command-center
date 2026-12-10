import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import AuditTrail from "./AuditTrail";

const rows = env({ items: [
  { seq: 12, at: "2026-12-09T06:10:00Z", actor: "pat@example.com", actor_roles: ["security_admin"], action: "request.approve.BREAK_GLASS", subject_type: "request", subject_id: "req0001", detail: { reason: "x" }, prev_hash: "a".repeat(64), hash: "b".repeat(64) },
  { seq: 11, at: "2026-12-09T06:00:00Z", actor: "pat@example.com", actor_roles: ["security_admin"], action: "request.create", subject_type: "request", subject_id: "req0001", detail: {}, prev_hash: "c".repeat(64), hash: "a".repeat(64) },
] });
const auditorMe = meFixture({ roles: ["auditor"], is_platform_admin: false, admin_source: null });

describe("Audit trail", () => {
  it("renders the hash chain, flags break-glass and links subjects", async () => {
    stubFetch({ "/api/me": auditorMe, "/api/audit": rows });
    renderWithApp(<AuditTrail />, { route: "/audit?subject_id=req0001" });
    const t = await screen.findByTestId("audit-table");
    const r = within(t).getAllByTestId("data-row");
    expect(r).toHaveLength(2);
    expect(within(r[0]).getByTestId("status-chip")).toHaveTextContent("request.approve.BREAK_GLASS");
    expect(r[0]).toHaveTextContent("aaaaaaaa");
    expect(within(r[0]).getByRole("link", { name: "req0001" })).toHaveAttribute("href", "/remediation/req0001");
    expect(screen.getByTestId("audit-export")).toHaveAttribute("href", "/api/audit/export?format=csv&subject_id=req0001");
    expect(screen.queryByTestId("own-entries-note")).not.toBeInTheDocument();
    fireEvent.click(r[0]);
    expect(await screen.findByTestId("audit-drawer")).toHaveTextContent("b".repeat(64));
  });

  it("verify chain shows ok with the head hash, or the first bad seq", async () => {
    let ok = true;
    stubFetch({ "/api/me": auditorMe, "/api/audit/verify": () => env(ok ? { ok: true, checked: 12, first_bad_seq: null, head_hash: "b".repeat(64), verified_at: "2026-12-09T06:11:00Z" } : { ok: false, checked: 12, first_bad_seq: 7, head_hash: "b".repeat(64), verified_at: "2026-12-09T06:11:00Z" }), "/api/audit": rows });
    renderWithApp(<AuditTrail />, { route: "/audit" });
    fireEvent.click(await screen.findByTestId("verify-chain"));
    const res = await screen.findByTestId("verify-result");
    expect(res).toHaveAttribute("data-ok", "true");
    expect(res).toHaveTextContent("Chain intact — 12 entries verified");
    ok = false;
    fireEvent.click(screen.getByTestId("verify-chain"));
    expect(await screen.findByText("Chain broken at seq 7")).toBeInTheDocument();
  });

  it("viewers see only their own entries; verify and export need the auditor role", async () => {
    stubFetch({ "/api/me": meFixture({ roles: ["viewer"], is_platform_admin: false, admin_source: null }), "/api/audit": env({ items: [] }) });
    renderWithApp(<AuditTrail />, { route: "/audit" });
    expect(await screen.findByTestId("own-entries-note")).toBeInTheDocument();
    expect(screen.getByTestId("verify-chain")).toBeDisabled();
    expect(screen.getByTestId("audit-export-disabled")).toBeInTheDocument();
    expect(await screen.findByText("No audit entries")).toBeInTheDocument();
  });

  it("degrades when the audit endpoint is missing", async () => {
    stubFetch({ "/api/me": auditorMe });
    renderWithApp(<AuditTrail />, { route: "/audit" });
    expect(await screen.findByText("Audit trail: not available yet")).toBeInTheDocument();
  });
});
