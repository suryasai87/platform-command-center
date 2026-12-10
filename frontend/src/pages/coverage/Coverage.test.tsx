import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Coverage from "./Coverage";

const row = (source_key: string, domain: string, label: string, status: string, extra: Record<string, unknown> = {}) => ({
  source_key, domain, label, status, detail: null, row_count: null, last_collected_at: status === "not_available" ? null : "2026-12-09T05:00:00Z",
  integration_required: null, docs_url: null, ...extra,
});

const ITEMS = [
  row("uc_grants", "security", "Unity Catalog grants", "live", { row_count: 375000 }),
  row("scim_workspace", "security", "Workspace SCIM", "live", { row_count: 9084 }),
  row("group_membership_account", "security", "Account-group membership", "partial", { detail: "account groups not assigned to the workspace cannot be expanded" }),
  row("account_admins", "security", "Account admins", "not_available", { integration_required: "Account-level service principal", docs_url: "https://docs.example.com/account-api" }),
  row("idp_federation", "security", "IdP sign-in + MFA logs", "not_available", { integration_required: "Okta System Log / Entra sign-in logs" }),
  row("billing_cost", "cost", "Billing cost", "live", { row_count: 437000 }),
  row("cloud_infra_cost", "cost", "Cloud infrastructure cost", "not_available", { detail: "system.billing.cloud_infra_cost is empty", integration_required: "AWS CUR export" }),
  row("itsm", "ops", "Support / ticket effort", "not_available", { integration_required: "ServiceNow / Jira integration" }),
  row("notifications", "ops", "Slack / email notifications", "partial", { detail: "in-app alerts only until a channel is configured" }),
];

describe("Coverage page", () => {
  it("groups every row by domain with status, detail, rows, last collected and the integration + docs link", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/coverage": env({ items: ITEMS, summary: { live: 3, partial: 2, not_available: 4 } }) });
    renderWithApp(<Coverage />);
    const sec = await screen.findByTestId("coverage-domain-security");
    const cost = screen.getByTestId("coverage-domain-cost");
    const ops = screen.getByTestId("coverage-domain-ops");
    // domains in order security → cost → ops
    const order = screen.getAllByTestId(/^coverage-domain-/).map((e) => e.getAttribute("data-testid"));
    expect(order).toEqual(["coverage-domain-security", "coverage-domain-cost", "coverage-domain-ops"]);
    expect(within(sec).getAllByRole("row")).toHaveLength(1 + 5);
    expect(within(cost).getAllByRole("row")).toHaveLength(1 + 2);
    expect(within(ops).getAllByRole("row")).toHaveLength(1 + 2);
    expect(sec).toHaveTextContent("5 sources · 2 live · 1 partial · 2 not available");
    expect(sec).toHaveTextContent("375.0k");
    const docs = within(sec).getByRole("link", { name: /docs/ });
    expect(docs).toHaveAttribute("href", "https://docs.example.com/account-api");
    expect(docs).toHaveAttribute("target", "_blank");
    expect(cost).toHaveTextContent("AWS CUR export");

    expect(screen.getByTestId("coverage-live")).toHaveTextContent("3");
    expect(screen.getByTestId("coverage-partial")).toHaveTextContent("2");
    expect(screen.getByTestId("coverage-na")).toHaveTextContent("4");
    expect(screen.getByTestId("coverage-sentence")).toHaveTextContent("3 of 9 telemetry sources are live, 2 are partial");
    expect(screen.getByTestId("coverage-bar-security")).toHaveTextContent("2/5 live");
    expect(screen.getAllByTestId("source-pill")[0]).toHaveAttribute("data-source", "lakebase");
  });

  it("filters by status", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/coverage": env({ items: ITEMS }) });
    renderWithApp(<Coverage />);
    await screen.findByTestId("coverage-domain-security");
    fireEvent.click(screen.getByRole("button", { name: /^Not available/ }));
    expect(within(screen.getByTestId("coverage-domain-security")).getAllByRole("row")).toHaveLength(1 + 2);
    expect(within(screen.getByTestId("coverage-domain-cost")).getAllByRole("row")).toHaveLength(1 + 1);
    fireEvent.click(screen.getByRole("button", { name: /^All/ }));
    expect(within(screen.getByTestId("coverage-domain-security")).getAllByRole("row")).toHaveLength(1 + 5);
  });

  it("shows explicit cards for the known gaps with the reported status, or 'not reported'", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/coverage": env({ items: ITEMS }) });
    renderWithApp(<Coverage />);
    await screen.findByTestId("coverage-domain-security");
    const gaps = screen.getByTestId("known-gaps");
    for (const id of ["cloud_infra", "account", "idp", "cloud_iam", "itsm", "notifications"]) expect(within(gaps).getByTestId(`gap-${id}`)).toBeInTheDocument();
    expect(screen.getByTestId("gap-cloud_infra")).toHaveTextContent("Not available");
    expect(screen.getByTestId("gap-cloud_infra")).toHaveTextContent("Integration required: AWS CUR export");
    expect(screen.getByTestId("gap-cloud_infra")).toHaveTextContent("system.billing.cloud_infra_cost is empty");
    expect(screen.getByTestId("gap-account")).toHaveTextContent("Not available"); // worst of partial + not_available
    expect(screen.getByTestId("gap-notifications")).toHaveTextContent("Partial");
    expect(screen.getByTestId("gap-cloud_iam")).toHaveTextContent("not reported");
    expect(screen.getByTestId("gap-cloud_iam")).toHaveTextContent("AWS IAM Access Analyzer export");
    expect(within(screen.getByTestId("gap-notifications")).getByRole("link")).toHaveAttribute("href", "/admin?tab=channels");
  });

  it("a missing endpoint shows a retryable error and still lists the known gaps", async () => {
    stubFetch({ "/api/me": meFixture() });
    renderWithApp(<Coverage />);
    expect(await screen.findByTestId("error-state")).toHaveTextContent("GET /api/coverage) is not deployed yet");
    expect(screen.getByTestId("gap-itsm")).toHaveTextContent("not reported");
    expect(screen.getByRole("heading", { level: 1, name: "Integrations & Coverage" })).toBeInTheDocument();
  });

  it("an empty list says so", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/coverage": env({ items: [], summary: { live: 0, partial: 0, not_available: 0 } }, "synthetic") });
    renderWithApp(<Coverage />);
    expect(await screen.findByText("No coverage rows yet")).toBeInTheDocument();
  });
});
