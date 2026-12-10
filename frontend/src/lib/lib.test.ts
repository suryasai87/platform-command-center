import { describe, expect, it, vi } from "vitest";
import { ApiError, apiUrl, del, errorMessage, get, isEnvelope, post, put, withQuery } from "./api";
import { csvCell, toCsv } from "./csv";
import { ago, bytes, compact, date, dateTime, duration, formatValue, humanize, parseJson, pct, pctDelta, pctRaw, usd, usdWithBasis } from "./format";

function stub(status: number, body: unknown) {
  const fn = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } }));
  vi.stubGlobal("fetch", fn);
  return fn;
}

async function caught(p: Promise<unknown>): Promise<ApiError> {
  try {
    await p;
  } catch (e) {
    return e as ApiError;
  }
  throw new Error("expected the call to fail");
}

describe("format", () => {
  it("money with basis", () => {
    expect(usd(1234.5)).toBe("$1,235");
    expect(usd(42.5)).toBe("$42.50");
    expect(usd(-12000, { compact: true })).toBe("−$12.0k");
    expect(usd(null)).toBe("—");
    expect(usdWithBasis(50800, "billed", { compact: true })).toBe("$50.8k billed");
    expect(usdWithBasis(undefined, "estimate")).toBe("—");
  });

  it("numbers and percents", () => {
    expect(compact(12345)).toBe("12.3k");
    expect(compact(375000)).toBe("375.0k");
    expect(compact(2_500_000)).toBe("2.5M");
    expect(compact(18_800)).toBe("18.8k");
    expect(pct(0.523)).toBe("52.3%");
    expect(pctRaw(340.46)).toBe("340.5%");
    expect(pctDelta(-12.25)).toBe("−12.3%");
    expect(bytes(3_100_000_000)).toBe("2.9 GB");
    expect(duration(135)).toBe("2 h 15 min");
    expect(humanize("PENDING_APPROVAL")).toBe("Pending approval");
  });

  it("dates absolute and relative", () => {
    const now = new Date("2026-12-09T12:00:00Z");
    expect(date("2026-12-07")).toBe("7 Dec 2026");
    expect(dateTime("2026-12-07T14:05:00Z")).toBe("7 Dec 2026, 14:05 UTC");
    expect(ago("2026-12-09T11:59:30Z", now)).toBe("just now");
    expect(ago("2026-12-09T09:00:00Z", now)).toBe("3 h ago");
    expect(ago("2026-12-05T12:00:00Z", now)).toBe("4 d ago");
    expect(ago("2026-12-09T15:00:00Z", now)).toBe("in 3 h");
    expect(ago(null)).toBe("—");
  });

  it("formatValue + parseJson", () => {
    expect(formatValue(null, "bool")).toBe("unknown");              // unknown ≠ false
    expect(formatValue(false, "bool")).toBe("no");
    expect(formatValue({ a: 1 })).toBe('{"a":1}');
    expect(parseJson('[{"kind":"principal"}]', [])).toEqual([{ kind: "principal" }]);
    expect(parseJson("not json", "fallback")).toBe("fallback");
  });
});

describe("api", () => {
  it("normalises paths and queries", () => {
    expect(apiUrl("cost/overview")).toBe("/api/cost/overview");
    expect(apiUrl("/api/me")).toBe("/api/me");
    expect(withQuery("/x", { a: 1, b: null, c: "", d: ["p", "q"] })).toBe("/x?a=1&d=p&d=q");
  });

  it("get returns the envelope, and wraps non-envelope bodies", async () => {
    stub(200, { source: "warehouse", as_of: "2026-12-09T00:00:00Z", degraded_reason: "lakebase: down", data: [1, 2] });
    expect(await get<number[]>("/security/findings")).toEqual({ source: "warehouse", as_of: "2026-12-09T00:00:00Z", degraded_reason: "lakebase: down", data: [1, 2] });
    stub(200, { email: "a@example.com" });
    expect(await get("/me")).toEqual({ source: null, as_of: null, degraded_reason: null, data: { email: "a@example.com" } });
    expect(isEnvelope({ source: "synthetic", data: null })).toBe(true);
    expect(isEnvelope({ source: "other", data: null })).toBe(false);
  });

  it("writes throw ApiError with the server's detail and code", async () => {
    const fn = stub(409, { detail: "request changed since the preview", code: "stale", version: 4 });
    const err = await caught(post("/remediation/requests/r1/execute", { token: "t" }));
    expect(err).toBeInstanceOf(ApiError);
    expect([err.status, err.code, err.detail]).toEqual([409, "stale", "request changed since the preview"]);
    expect((err.body as { version: number }).version).toBe(4);
    expect(fn.mock.calls[0][1]).toMatchObject({ method: "POST", body: '{"token":"t"}' });
    stub(503, { detail: "read-only", code: "kiosk" });
    expect(errorMessage(await caught(put("/x", {})))).toContain("kiosk mode");
    stub(200, { ok: true });
    expect(await del("/x")).toEqual({ ok: true });
  });

  it("network failures become ApiError status 0", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("Failed to fetch"); }));
    const err = await caught(post("/x"));
    expect(err).toBeInstanceOf(ApiError);
    expect([err.status, err.code]).toEqual([0, "network"]);
    expect((await caught(get("/y"))).status).toBe(0);
  });
});

describe("csv", () => {
  it("quotes and neutralises formulas", () => {
    expect(csvCell('a "b", c')).toBe('"a ""b"", c"');
    expect(csvCell("=HYPERLINK(x)")).toBe("'=HYPERLINK(x)");
    expect(csvCell(-5)).toBe("-5");                     // numbers are not formulas
    expect(csvCell(null)).toBe("");
    expect(toCsv(["a", "b"], [[1, "x\ny"]])).toBe('a,b\r\n1,"x\ny"\r\n');
  });
});
