import { createContext, ReactNode, useCallback, useContext, useMemo } from "react";
import { useApi } from "../hooks/useApi";
import type { ApiError } from "../lib/api";
import type { Me, Role } from "../lib/types";

export interface MeState {
  me: Me | null;
  roles: Role[];
  loading: boolean;
  error: ApiError | null;
  /** Holds any of `roles` — platform_admin satisfies every check; no args = any signed-in user. */
  can: (...roles: Role[]) => boolean;
  /** Exact role membership (no platform_admin implication). */
  has: (role: Role) => boolean;
  refresh: () => void;
}

const Ctx = createContext<MeState | null>(null);

/** Loads /api/me once (refresh after a role change). While it is loading or failed, `can()` is false. */
export function MeProvider({ children }: { children: ReactNode }) {
  const res = useApi<Me>("/me");
  const me = res.data && typeof res.data === "object" && "email" in res.data ? res.data : null;
  const roles = useMemo<Role[]>(() => (me?.roles ?? []) as Role[], [me]);
  const can = useCallback((...want: Role[]) => {
    if (!me || me.anonymous) return false;
    if (roles.includes("platform_admin")) return true;
    return want.length === 0 || want.some((r) => roles.includes(r));
  }, [me, roles]);
  const has = useCallback((role: Role) => roles.includes(role), [roles]);
  const value = useMemo<MeState>(() => ({ me, roles, loading: res.loading, error: res.error, can, has, refresh: res.refresh }),
    [me, roles, res.loading, res.error, can, has, res.refresh]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useMe(): MeState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useMe must be used inside <MeProvider>");
  return v;
}
