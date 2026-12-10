import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import { chartOf, relatedLinks, tableOf } from "./answer";
import AskGenie from "./AskGenie";

const SPACE = env({ available: true, space_id: "01f1", title: "Platform Command Center", url: "https://ws.example.com/genie/rooms/01f1",
  sample_questions: ["Which workspaces spent the most in the last 7 days?", "Who holds MANAGE on a catalog?"] });

const SPEND = {
  conversation_id: "c-1", message_id: "m-1", status: "COMPLETED",
  text: "The **top workspace** is `the reference workspace`.\n\n- billed cost only\n- last 7 days",
  sql: "SELECT workspace_name, SUM(billed_cost) AS billed_cost FROM cost_daily GROUP BY 1 ORDER BY 2 DESC",
  columns: [{ name: "workspace_name", type: "STRING" }, { name: "billed_cost", type: "DOUBLE" }],
  rows: [["the reference workspace", "1234.5"], ["sandbox", "88"]],
  suggested_questions: ["Break that down by product"],
};

describe("Ask Genie", () => {
  it("asks a sample question and renders text, collapsible SQL with copy, the table, a quick chart and page links; follow-ups reuse the conversation", async () => {
    const { calls, bodies } = stubFetch({ "/api/me": meFixture(), "/api/genie/space": SPACE, "/api/genie/ask": SPEND });
    renderWithApp(<AskGenie />);
    expect(screen.getByTestId("genie-banner")).toHaveTextContent("Genie answers questions; it never changes anything");
    const samples = await screen.findByTestId("genie-samples");
    fireEvent.click(within(samples).getByRole("button", { name: "Which workspaces spent the most in the last 7 days?" }));
    const answer = await screen.findByTestId("genie-answer");
    expect(bodies[calls.indexOf("POST /api/genie/ask")]).toEqual({ question: "Which workspaces spent the most in the last 7 days?" });
    expect(within(answer).getByTestId("genie-text")).toHaveTextContent("The top workspace is the reference workspace.");
    expect(within(answer).getByText("top workspace").tagName).toBe("STRONG");
    expect(within(answer).getAllByRole("listitem")).toHaveLength(2);
    const sql = within(answer).getByTestId("genie-sql");
    expect(sql.tagName).toBe("DETAILS");
    expect(sql).not.toHaveAttribute("open");
    fireEvent.click(within(sql).getByTestId("genie-sql-copy"));
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(SPEND.sql);
    expect(within(answer).getByTestId("genie-result")).toHaveTextContent("the reference workspace");
    expect(within(answer).getByTestId("genie-chart")).toHaveAttribute("data-kind", "bar");
    expect(within(within(answer).getByTestId("genie-related")).getByRole("link", { name: /Cost Explorer/ })).toHaveAttribute("href", "/cost/explorer");

    fireEvent.click(within(screen.getByTestId("genie-suggestions")).getByRole("button", { name: "Break that down by product" }));
    await waitFor(() => expect(calls.filter((c) => c === "POST /api/genie/ask")).toHaveLength(2));
    expect(bodies[calls.lastIndexOf("POST /api/genie/ask")]).toEqual({ question: "Break that down by product", conversation_id: "c-1" });
    await waitFor(() => expect(screen.getAllByTestId("genie-answer")).toHaveLength(2));

    fireEvent.click(screen.getByTestId("genie-new"));
    expect(screen.queryByTestId("genie-turn")).not.toBeInTheDocument();
    expect(screen.getByTestId("genie-intro")).toBeInTheDocument();
  });

  it("typing a question and pressing Enter asks it; a principal in the answer links to the Access Explorer", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/genie/space": SPACE, "/api/genie/ask": {
      conversation_id: "c-2", status: "COMPLETED", text: "One user holds MANAGE.", sql: "SELECT …",
      columns: ["principal", "privilege", "securable"], rows: [["ava.chen@example.com", "MANAGE", "main"]] } });
    renderWithApp(<AskGenie />);
    const box = await screen.findByLabelText("Your question");
    fireEvent.change(box, { target: { value: "Who holds MANAGE on a catalog?" } });
    fireEvent.keyDown(box, { key: "Enter" });
    const related = await screen.findByTestId("genie-related");
    expect(within(related).getByRole("link", { name: /ava.chen@example.com in Access Explorer/ }))
      .toHaveAttribute("href", "/security/access?principal=USER%3Aava.chen%40example.com");
    expect(screen.queryByTestId("genie-chart")).not.toBeInTheDocument(); // three columns → no quick chart
  });

  it("a failed ask shows the error with a retry", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/genie/space": SPACE, "/api/genie/ask": { __status: 502, __body: { detail: "Genie timed out", code: "genie_timeout" } } });
    renderWithApp(<AskGenie />);
    fireEvent.click(within(await screen.findByTestId("genie-samples")).getAllByRole("button")[0]);
    const turn = await screen.findByTestId("genie-turn");
    expect(await within(turn).findByTestId("error-state")).toHaveTextContent("Genie timed out");
    expect(within(turn).getByRole("button", { name: /Retry/ })).toBeInTheDocument();
  });

  it.each([
    ["the space endpoint is missing", { __status: 404, __body: { detail: "Not Found" } }, "The Genie endpoint is not deployed yet."],
    ["the space is not configured", env({ available: false, space_id: null, sample_questions: [] }), "No Genie space is configured"],
  ])("shows the unavailable state when %s (and keeps the banner)", async (_n, space, text) => {
    stubFetch({ "/api/me": meFixture(), "/api/genie/space": space });
    renderWithApp(<AskGenie />);
    expect(await screen.findByTestId("genie-unavailable")).toHaveTextContent(text);
    expect(screen.getByTestId("genie-banner")).toBeInTheDocument();
    expect(screen.queryByTestId("genie-form")).not.toBeInTheDocument();
  });
});

describe("answer helpers", () => {
  it("normalises rows, picks a chart only for label + number results, and finds related pages", () => {
    const t = tableOf({ conversation_id: null, rows: [{ day: "2026-12-01", billed_cost: 10 }, { day: "2026-12-02", billed_cost: 12 }] });
    expect(t.cols).toEqual(["day", "billed_cost"]);
    expect(chartOf(t.cols, t.rows)?.kind).toBe("trend");
    expect(chartOf(["a", "b"], [{ a: "x", b: "n/a" }, { a: "y", b: 2 }])).toBeNull();
    expect(relatedLinks({ conversation_id: null, text: "There are 3 open critical findings" }).map((l) => l.to)).toEqual(["/security/findings"]);
    expect(relatedLinks({ conversation_id: null, columns: ["principal_key"], rows: [["SP:1234-abcd"]] })[0].to).toBe("/security/access?principal=SP%3A1234-abcd");
  });
});
