// Thin fetch layer for /api.
//   get<T>(path)          → Envelope<T> (non-envelope bodies such as /api/me are wrapped with source null)
//   post / put / del<T>   → the parsed JSON body; any non-2xx throws ApiError(status, detail, code)
// Reads may also throw ApiError (404, network) — useApi() turns that into an error state.
import type { Envelope, Source } from "./types";

export class ApiError extends Error {
  status: number;
  code: string;
  detail: string;
  body: unknown;
  constructor(status: number, detail: string, code = "error", body: unknown = null) {
    super(detail || `Request failed (${status})`);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.body = body;
  }
}

/** Accepts "/overview", "overview" or "/api/overview" and returns "/api/overview". */
export function apiUrl(path: string): string {
  if (/^https?:\/\//.test(path)) return path;
  const p = path.startsWith("/") ? path : `/${path}`;
  return p.startsWith("/api/") || p === "/api" ? p : `/api${p}`;
}

/** Build "path?a=1&b=x", skipping null / undefined / "" values; arrays repeat the key. */
export function withQuery(path: string, params: Record<string, string | number | boolean | null | undefined | (string | number)[]>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === null || v === undefined || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => q.append(k, String(x)));
    else q.set(k, String(v));
  }
  const s = q.toString();
  if (!s) return path;
  return `${path}${path.includes("?") ? "&" : "?"}${s}`;
}

async function parse(res: Response): Promise<unknown> {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

export function toApiError(status: number, body: unknown): ApiError {
  if (body && typeof body === "object") {
    const b = body as Record<string, unknown>;
    const detail = typeof b.detail === "string" ? b.detail : Array.isArray(b.detail) ? JSON.stringify(b.detail) : `Request failed (${status})`;
    return new ApiError(status, detail, typeof b.code === "string" ? b.code : `http_${status}`, body);
  }
  return new ApiError(status, typeof body === "string" && body.length < 300 ? body : `Request failed (${status})`, `http_${status}`, body);
}

const SOURCES: Source[] = ["lakebase", "warehouse", "synthetic", "live"];

/** True when a response body is the read Envelope ({source, as_of, data}). */
export function isEnvelope(body: unknown): body is Envelope<unknown> {
  return !!body && typeof body === "object" && "data" in (body as object) && SOURCES.includes((body as { source?: Source }).source as Source);
}

/** GET returning the raw JSON body. */
export async function getRaw<T = unknown>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(apiUrl(path), { ...init, headers: { Accept: "application/json", ...(init?.headers || {}) } });
  } catch {
    throw new ApiError(0, "The app backend is unreachable — check your connection and retry.", "network");
  }
  const body = await parse(res);
  if (!res.ok) throw toApiError(res.status, body);
  return body as T;
}

/** GET a read endpoint → its Envelope (a non-envelope body is wrapped: source/as_of/degraded_reason null). */
export async function get<T = unknown>(path: string, init?: RequestInit): Promise<Envelope<T>> {
  const body = await getRaw<unknown>(path, init);
  if (isEnvelope(body)) {
    return { source: body.source, as_of: body.as_of ?? null, degraded_reason: body.degraded_reason ?? null, data: body.data as T };
  }
  return { source: null, as_of: null, degraded_reason: null, data: body as T };
}

async function send<T>(method: "POST" | "PUT" | "PATCH" | "DELETE", path: string, body?: unknown, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(apiUrl(path), {
      ...init,
      method,
      headers: { Accept: "application/json", ...(body !== undefined ? { "Content-Type": "application/json" } : {}), ...(init?.headers || {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, "The app backend is unreachable — nothing was saved.", "network");
  }
  const parsed = await parse(res);
  if (!res.ok) throw toApiError(res.status, parsed);
  return parsed as T;
}

export const post = <T = unknown>(path: string, body?: unknown, init?: RequestInit) => send<T>("POST", path, body, init);
export const put = <T = unknown>(path: string, body?: unknown, init?: RequestInit) => send<T>("PUT", path, body, init);
export const patch = <T = unknown>(path: string, body?: unknown, init?: RequestInit) => send<T>("PATCH", path, body, init);
export const del = <T = unknown>(path: string, body?: unknown, init?: RequestInit) => send<T>("DELETE", path, body, init);

/** Human message for an error from any call (keeps the server's detail; explains the common statuses). */
export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 403) return e.detail || "You do not have the role this action needs.";
    if (e.status === 503 && e.code === "kiosk") return "This deployment is read-only (kiosk mode) — nothing was saved.";
    return e.detail || e.message;
  }
  return e instanceof Error ? e.message : String(e);
}
