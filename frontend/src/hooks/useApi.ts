import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, get } from "../lib/api";
import type { Source } from "../lib/types";

export interface ApiState<T> {
  data: T | null;
  /** Which tier served the read (null for non-envelope endpoints such as /api/me). */
  source: Source | null;
  as_of: string | null;
  degraded_reason: string | null;
  loading: boolean;
  error: ApiError | null;
  /** Re-fetch (keeps the previous data on screen while loading). */
  refresh: () => void;
  /** Alias of refresh. */
  reload: () => void;
}

export interface UseApiOptions {
  /** Re-fetch every N ms (e.g. 30000 for the alerts bell). Paused while the tab is hidden. */
  pollMs?: number;
}

/**
 * GET an /api path and unwrap the read Envelope. `path = null` skips the request (e.g. until an id is known).
 * Re-fetches when `path` or any `deps` change; ignores stale responses; errors become `error` (never thrown).
 */
export function useApi<T>(path: string | null, deps: unknown[] = [], opts: UseApiOptions = {}): ApiState<T> {
  const [state, setState] = useState<Omit<ApiState<T>, "refresh" | "reload">>({
    data: null, source: null, as_of: null, degraded_reason: null, loading: path !== null, error: null,
  });
  const seq = useRef(0);
  const [tick, setTick] = useState(0);
  const refresh = useCallback(() => setTick((t) => t + 1), []);

  useEffect(() => {
    if (path === null) {
      setState((s) => ({ ...s, loading: false }));
      return;
    }
    const my = ++seq.current;
    setState((s) => ({ ...s, loading: true, error: null }));
    get<T>(path)
      .then((env) => {
        if (my !== seq.current) return;
        setState({ data: env.data, source: env.source, as_of: env.as_of, degraded_reason: env.degraded_reason, loading: false, error: null });
      })
      .catch((e: unknown) => {
        if (my !== seq.current) return;
        const err = e instanceof ApiError ? e : new ApiError(0, e instanceof Error ? e.message : String(e), "client");
        setState((s) => ({ ...s, loading: false, error: err }));
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, tick, ...deps]);

  useEffect(() => {
    if (!opts.pollMs || path === null) return;
    const id = setInterval(() => {
      if (typeof document === "undefined" || document.visibilityState !== "hidden") refresh();
    }, opts.pollMs);
    return () => clearInterval(id);
  }, [opts.pollMs, path, refresh]);

  return { ...state, refresh, reload: refresh };
}
