"""The alerts poller — one leader per deployment (``pg_try_advisory_lock`` held on a dedicated session), one cycle every
``pcc.policy.fast_lane_interval_s`` (default 120 s, clamped 30–3600).

Cycle (leader only; every step is isolated — a failing step is recorded and the next one runs):

1. **watch list** — make sure every ledger object (sandbox warehouse / job / group / UC table + schema) is watched.
2. **fast lane** — poll each enabled ``pcc.watch_item`` (admins group, all-SP entitlements, UC permissions, workspace
   ACLs, group members), fingerprint vs ``pcc.fast_lane_state``, alerts for sensitive ADDITIONS (source
   ``fast_lane``, granting actor "pending audit correlation" until the audit job correlates it).
3. **privilege events** — new ``pcc_serving.privilege_events`` since the cursor (``collected_at``, ``event_id``):
   rule match → alert (dedupe on event_id; a burst of identical events in one cycle becomes one alert listing every
   event id), and ENRICH a fast-lane alert for the same principal + securable + privilege within ±2 h.
4. **provisioning events** — unusual ``provisioning_events`` → cost alerts.
5. **cost candidates** — ``backend.cost.alerts.cost_alert_candidates()`` when that module exists.
6. **notifications** — in-app rows (always) + Slack webhooks (only when a channel with a secret is configured).
7. **sweeps** — expire 72 h-old pending requests; finalise executor job runs.
State: ``pcc.poller_status`` (name ``alerts``: runs, leader, last_run_at / last_ok_at / last_error, state.cursors,
state.last_cycle with per-step timings, state.last_diffs).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from psycopg.types.json import Jsonb

from backend.core import config, lakebase
from backend.core.config import get_settings
from backend.core.jsonutil import clean, iso_ts, loads
from backend.alerts import fastlane, rules, sensitivity, store, tuning
from backend.alerts.tuning import ADMIN_FLOOR, NEVER_BURST, expand_event  # noqa: F401 — re-exported
from backend.remediation import catalogue as cat

log = logging.getLogger("pcc.alerts.poller")

NAME = "alerts"
DEFAULT_INTERVAL_S = 120
BOOTSTRAP_LOOKBACK_MIN = 60
MAX_EVENTS = 2000
BURST_MIN = 4
ACTOR = "system:alerts-poller"
FAST_LANE_WORKERS = 6


def lock_key() -> int:
    """Advisory-lock key of the poller — per app schema, so the deployed app (``pcc``) and local runs (``pcc_dev``)
    in the same Lakebase database never block each other."""
    return int(hashlib.sha256(f"pcc-alerts-poller:{get_settings().app_schema}".encode()).hexdigest()[:15], 16)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _cursor_ts(value: Any) -> str:
    """Full-precision ISO timestamp (microseconds kept — a truncated cursor would re-read the last event)."""
    if isinstance(value, dt.datetime):
        return (value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)).isoformat()
    return str(value)


def api_get(path: str, query: dict | None = None) -> Any:
    return config.workspace_client().api_client.do("GET", path, query=query)


class CycleGet:
    """Memoises identical GETs for ONE fast-lane cycle (thread-safe; one in-flight fetch per key) — the SCIM
    ServicePrincipals pages serve both the entitlements item and the non-admin group-membership fallback."""

    def __init__(self, get: Any) -> None:
        self._get = get
        self._lock = threading.Lock()
        self._keys: dict[tuple, threading.Lock] = {}
        self._hits: dict[tuple, tuple[bool, Any]] = {}
        self.calls = 0

    def __call__(self, path: str, query: dict | None = None) -> Any:
        key = (path, tuple(sorted((query or {}).items())))
        with self._lock:
            klock = self._keys.setdefault(key, threading.Lock())
        with klock:
            if key not in self._hits:
                self.calls += 1
                try:
                    self._hits[key] = (True, self._get(path, query) if query else self._get(path))
                except Exception as exc:  # noqa: BLE001 — the same failure is re-raised to every caller
                    self._hits[key] = (False, exc)
            ok, value = self._hits[key]
        if not ok:
            raise value
        return value


# ---------------------------------------------------------------------------------------------- impact text

def impact_text(change_kind: str, principal: str, privilege: str, resource: str, sens: dict | None) -> tuple[str, str]:
    """→ (risk_class, plain-English potential impact)."""
    if not sens:
        pii = ""
    elif str(sens.get("basis") or "").startswith("system.data_classification"):
        pii = f" The data is classified PII ({sens.get('basis')})."
    else:
        pii = f" The table looks like PII ({sens.get('basis')}: {', '.join(sens.get('columns') or [])})."
    p = (privilege or "").upper()
    if change_kind == "ADMIN_ADD":
        if str(resource).lower() == "account":
            return "admin_change", f"{principal} became an ACCOUNT admin: control of every workspace, identity and metastore of the account."
        return "admin_change", (f"{principal} became a workspace admin: full control of every ACL, SCIM identity, secret "
                                "scope and cluster in the workspace.")
    if change_kind == "ENTITLEMENT_ADD":
        if p == "ALLOW-CLUSTER-CREATE":
            return "privilege_escalation", (f"{principal} can now create clusters of any size the policies allow — "
                                            "uncontrolled spend and a compute path around data controls.")
        return "privilege_escalation", f"{principal} gained the {privilege} entitlement."
    if change_kind in ("GROUP_ADD",):
        return "excessive_access", f"{principal} inherits every grant, ACL and entitlement of the group it joined ({resource})."
    if change_kind == "ACL_CHANGE":
        return "excessive_access", (f"{p} on {resource} lets {principal} change its configuration and permissions "
                                    "(cost and access-control impact)." if p in cat.SENSITIVE_WS_LEVELS
                                    else f"{principal} gained {privilege} on {resource}.")
    if change_kind == "OWNER_CHANGE":
        return "privilege_escalation", f"{principal} now owns {resource}: every privilege on it, incl. granting them to anyone."
    if p == "MANAGE":
        return "privilege_escalation", (f"MANAGE lets {principal} grant any privilege on {resource} to anyone and manage the "
                                        f"object — a privilege-escalation path.{pii}")
    if p == "ALL_PRIVILEGES":
        return "excessive_access", f"ALL_PRIVILEGES gives {principal} full read/write/manage of {resource} and its children.{pii}"
    if p == "OWNER":
        return "privilege_escalation", f"{principal} owns {resource}.{pii}"
    if change_kind == "IDENTITY_DEACTIVATE":
        return "identity_change", f"{principal} was deactivated (jobs / tokens of it stop working)."
    if change_kind == "TOKEN_CREATE":
        return "identity_change", f"a personal access token was created by / for {principal}."
    return "sensitive_exposure", f"{principal} gained {privilege} on {resource}.{pii}"


# ---------------------------------------------------------------------------------------------- the poller

class Poller:
    def __init__(self) -> None:
        self.ident = f"{socket.gethostname()}:{os.getpid()}"
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._cycle_lock = threading.Lock()
        self._lock_conn: Any = None
        self._pool: Any = None
        self._key: int | None = None
        self._retirement_checked = False
        self.leader = False
        self.leader_since: dt.datetime | None = None
        self.last_cycle: dict | None = None
        self.last_error: str | None = None
        self.cycles_done = threading.Condition()
        self.cycle_count = 0
        self._names: dict[str, str] = {}

    # ---- lifecycle
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="pcc-alerts-poller", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        self._release()

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _loop(self) -> None:
        while not self._stop.is_set():
            interval = DEFAULT_INTERVAL_S
            try:
                interval = self.interval_s()
                if self.elect():
                    self.run_cycle()
            except Exception as exc:  # noqa: BLE001 — the poller survives everything
                self.last_error = f"{type(exc).__name__}: {str(exc)[:300]}"
                log.warning("poller loop error: %s", self.last_error)
            self._wake.wait(timeout=interval)
            self._wake.clear()

    def wake(self) -> None:
        self._wake.set()

    # ---- leader election
    def elect(self) -> bool:
        """Hold ``pg_try_advisory_lock`` on a dedicated session; re-check it every cycle."""
        if self._lock_conn is not None:
            try:
                self._lock_conn.execute("SELECT 1")
                return True
            except Exception:  # noqa: BLE001 — the session died, so did the lock
                self._release()
        try:
            p = lakebase.pool()
            conn = p.getconn(timeout=10)
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"store unavailable: {getattr(exc, 'detail', exc)}"
            return False
        try:
            self._key = lock_key()
            got = bool(conn.execute("SELECT pg_try_advisory_lock(%s)", (self._key,)).fetchone()[0])
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"leader election failed: {exc}"
            self._return(p, conn)
            return False
        if not got:
            self._return(p, conn)
            self.leader = False
            return False
        self._lock_conn, self._pool = conn, p
        self.leader, self.leader_since = True, _now()
        log.info("alerts poller: %s is the leader", self.ident)
        return True

    @staticmethod
    def _return(p: Any, conn: Any) -> None:
        try:
            p.putconn(conn)
        except Exception:  # noqa: BLE001
            pass

    def _release(self) -> None:
        conn, self._lock_conn = self._lock_conn, None
        self.leader = False
        if conn is None:
            return
        try:
            conn.execute("SELECT pg_advisory_unlock(%s)", (self._key or lock_key(),))
        except Exception:  # noqa: BLE001
            pass
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
        if self._pool is not None:
            self._return(self._pool, conn)

    # ---- config
    def interval_s(self) -> int:
        try:
            rows = lakebase.app_query("SELECT value FROM policy WHERE key = 'fast_lane_interval_s'")
            v = int(float(rows[0]["value"])) if rows else DEFAULT_INTERVAL_S
        except Exception:  # noqa: BLE001
            v = DEFAULT_INTERVAL_S
        return max(30, min(3600, v))

    # ---- one cycle
    def run_cycle(self, *, only: str | None = None) -> dict:
        with self._cycle_lock:
            return self._cycle(only)

    def _cycle(self, only: str | None) -> dict:
        started = _now()
        t0 = time.perf_counter()
        steps: dict[str, dict] = {}
        created: list[dict] = []
        diffs_out: list[dict] = []
        ctx: dict[str, Any] = {"policies": self._policies()}

        def step(name: str, fn) -> None:
            s0 = time.perf_counter()
            try:
                res = fn() or {}
                steps[name] = {"ok": True, "ms": round((time.perf_counter() - s0) * 1000, 1), **res}
            except Exception as exc:  # noqa: BLE001 — isolate every step
                log.warning("poller step %s failed", name, exc_info=True)
                steps[name] = {"ok": False, "ms": round((time.perf_counter() - s0) * 1000, 1),
                               "error": f"{type(exc).__name__}: {str(getattr(exc, 'detail', exc))[:300]}"}

        if only is None and not self._retirement_checked:
            step("retirement", lambda: self.retire_once(ctx))
        step("watch_list", self.ensure_watch_items)
        step("fast_lane", lambda: self.fast_lane(ctx, created, diffs_out, only=only))
        if only is None:
            step("privilege_events", lambda: self.privilege_events(ctx, created))
            step("provisioning_events", lambda: self.provisioning_events(ctx, created))
            step("cost_candidates", lambda: self.cost_candidates(created))
            step("sweeps", self.sweeps)
        step("notifications", lambda: self.notifications(created))
        ok = all(s.get("ok") for s in steps.values())
        summary = {"started_at": iso_ts(started), "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
                   "ok": ok, "steps": steps, "alerts_created": len(created),
                   "created": [{"alert_id": a["alert_id"], "severity": a["severity"], "title": a["title"]} for a in created[:20]]}
        self.last_cycle = summary
        self._record(summary, diffs_out, ok)
        with self.cycles_done:
            self.cycle_count += 1
            self.cycles_done.notify_all()
        return summary

    def _policies(self) -> dict:
        out = {"alert_rules": None, "sensitive_privileges": None, "broad_grantees": None, "cost_alert_thresholds": None,
               "alert_lookback_hours": None, "alert_relevance": None}
        try:
            rows = lakebase.app_query("SELECT key, value FROM policy WHERE key = ANY(%s)", (list(out),))
            out.update({r["key"]: r["value"] for r in rows})
        except Exception as exc:  # noqa: BLE001
            log.info("policy read failed: %s", exc)
        return out

    def _record(self, summary: dict, diffs: list[dict], ok: bool) -> None:
        try:
            with lakebase.transaction() as conn:
                rows = lakebase.fetch_all(conn, "SELECT state FROM poller_status WHERE name = %s FOR UPDATE", (NAME,))
                state = dict((rows[0]["state"] if rows else None) or {})
                state["last_cycle"] = summary
                if diffs:
                    state["last_diffs"] = (diffs + list(state.get("last_diffs") or []))[:50]
                err = None if ok else "; ".join(f"{k}: {v.get('error')}" for k, v in summary["steps"].items() if not v.get("ok"))
                conn.execute(
                    "INSERT INTO poller_status (name, last_run_at, last_ok_at, last_error, runs, leader, state, interval_s, "
                    "leader_since) VALUES (%s, now(), CASE WHEN %s THEN now() END, %s, 1, %s, %s, %s, %s) "
                    "ON CONFLICT (name) DO UPDATE SET last_run_at = now(), "
                    "last_ok_at = CASE WHEN %s THEN now() ELSE poller_status.last_ok_at END, last_error = EXCLUDED.last_error, "
                    "runs = poller_status.runs + 1, leader = EXCLUDED.leader, state = EXCLUDED.state, "
                    "interval_s = EXCLUDED.interval_s, leader_since = EXCLUDED.leader_since",
                    (NAME, ok, err, self.ident, Jsonb(clean(state)), self.interval_s(), self.leader_since, ok))
        except Exception as exc:  # noqa: BLE001
            log.warning("poller status write failed: %s", exc)

    def _cursor(self, name: str) -> dict:
        rows = lakebase.app_query("SELECT state FROM poller_status WHERE name = %s", (NAME,))
        return dict(((rows[0]["state"] or {}).get("cursors") or {}).get(name) or {}) if rows else {}

    def _set_cursor(self, name: str, cursor: dict) -> None:
        with lakebase.transaction() as conn:
            conn.execute("INSERT INTO poller_status (name, runs, state) VALUES (%s, 0, %s) ON CONFLICT (name) DO UPDATE SET "
                         "state = jsonb_set(coalesce(poller_status.state, '{}'::jsonb), '{cursors}', "
                         "coalesce(poller_status.state -> 'cursors', '{}'::jsonb) || %s)",
                         (NAME, Jsonb({"cursors": {name: cursor}}), Jsonb({name: cursor})))

    # ---- 1. watch list from the ledger
    def ensure_watch_items(self) -> dict:
        from backend.remediation import context

        s = get_settings()
        led = context.scope_context().ledger
        if not led.usable:
            return {"added": 0, "note": f"ledger unavailable: {led.error}"}
        items = []
        for r in led.rows:
            t, rid, name = str(r.get("resource_type") or "").upper(), str(r.get("resource_id") or ""), r.get("resource_name")
            if t == "SQL_WAREHOUSE":
                items.append(("ws_acl", "sql/warehouses", rid, f"Sandbox warehouse {name}"))
            elif t == "JOB":
                items.append(("ws_acl", "jobs", rid, f"Sandbox job {name}"))
            elif t == "CLUSTER":
                items.append(("ws_acl", "clusters", rid, f"Sandbox cluster {name}"))
            elif t == "WORKSPACE_GROUP":
                items.append(("group_members", "group", rid, f"Sandbox group {name}"))
            elif t in ("UC_TABLE", "UC_SCHEMA") and rid.lower().startswith(f"{s.catalog}.{s.sandbox_schema}".lower()):
                items.append(("uc_permissions", "table" if t == "UC_TABLE" else "schema", rid.lower(), f"Sandbox {t[3:].lower()} {name}"))
        if not items:
            return {"added": 0, "ledger_objects": len(led.rows)}
        values = ", ".join(["(%s, %s, %s, %s, %s)"] * len(items))
        rows = lakebase.app_query(f"INSERT INTO watch_item (kind, target_type, target, label, added_by) VALUES {values} "
                                  "ON CONFLICT (kind, target_type, target) DO NOTHING RETURNING watch_id",
                                  tuple(x for it in items for x in (*it, ACTOR)))
        return {"added": len(rows), "ledger_objects": len(led.rows)}

    # ---- 2. fast lane
    _UPSERT = ("INSERT INTO fast_lane_state (watch_id, fingerprint, state, polled_at, error, mode, coverage, mode_reason, "
               "primary_denied_at, primary_denial) VALUES (%(w)s, %(fp)s, %(st)s, now(), NULL, %(mode)s, %(cov)s, %(why)s, "
               "CASE WHEN %(attempted)s THEN now() END, %(denial)s) ON CONFLICT (watch_id) DO UPDATE SET "
               "fingerprint = CASE WHEN %(keep)s THEN fast_lane_state.fingerprint ELSE EXCLUDED.fingerprint END, "
               "state = CASE WHEN %(keep)s THEN fast_lane_state.state ELSE EXCLUDED.state END, "
               "polled_at = now(), error = NULL, mode = EXCLUDED.mode, coverage = EXCLUDED.coverage, "
               "mode_reason = EXCLUDED.mode_reason, "
               "primary_denied_at = CASE WHEN %(denial)s::text IS NULL THEN NULL WHEN %(attempted)s THEN now() "
               "ELSE fast_lane_state.primary_denied_at END, primary_denial = EXCLUDED.primary_denial")

    @staticmethod
    def _meta(res: dict) -> tuple:
        return (res.get("mode"), res.get("coverage"), res.get("reason"), res.get("denied"))

    def _store_poll(self, conn: Any, item: dict, res: dict, ctx: dict, created: list, touched: list | None = None,
                    prev: dict | None = None) -> None:
        """Persist one poll result and raise alerts for sensitive additions. The state is written only when it changed
        (or on a baseline); an unchanged item whose mode / coverage did not change only gets ``polled_at`` (batched via
        ``touched``). ``audit_only`` items keep no state — a later successful API read is a fresh baseline."""
        if not res["ok"]:
            conn.execute("INSERT INTO fast_lane_state (watch_id, polled_at, error) VALUES (%s, now(), %s) "
                         "ON CONFLICT (watch_id) DO UPDATE SET polled_at = now(), error = EXCLUDED.error",
                         (item["watch_id"], res["error"]))
            return
        audit_only = res.get("mode") == "audit_only"
        write_state = audit_only or res.get("changed") or res.get("baseline")
        same_meta = prev is not None and (prev.get("mode"), prev.get("coverage"), prev.get("mode_reason"),
                                          prev.get("primary_denial")) == self._meta(res) and not res.get("primary_attempted")
        if not write_state and same_meta and touched is not None:
            touched.append(item["watch_id"])
        else:
            conn.execute(self._UPSERT, {
                "w": item["watch_id"], "fp": None if audit_only else res["fingerprint"],
                "st": None if audit_only else Jsonb(clean(res["state"])), "mode": res.get("mode") or "fast_lane",
                "cov": res.get("coverage"), "why": res.get("reason"), "denial": res.get("denied"),
                "attempted": bool(res.get("primary_attempted")), "keep": not write_state})
        for d in res.get("diffs") or []:
            if d["change"] == "added":
                a = self._diff_alert(conn, item, d, res, ctx)
                if a is not None:
                    created.append(a)
        if item["kind"] == "sp_entitlements" and res.get("state"):
            for app_id, sp in (res["state"].get("service_principals") or {}).items():
                if sp.get("name"):
                    self._names[app_id.lower()] = sp["name"]

    @staticmethod
    def _previous(watch_ids: list[str] | None = None) -> dict[str, dict]:
        rows = lakebase.app_query("SELECT watch_id, fingerprint, state, polled_at, mode, coverage, mode_reason, "
                                  "primary_denied_at, primary_denial FROM fast_lane_state"
                                  + (" WHERE watch_id = ANY(%s)" if watch_ids else ""), (watch_ids,) if watch_ids else None)
        return {r["watch_id"]: r for r in rows}

    def poll_item(self, item: dict, ctx: dict | None = None) -> dict:
        """Poll ONE watch item now (post-remediation verification): store its state, raise + notify alerts."""
        ctx = ctx or {"policies": self._policies()}
        created: list[dict] = []
        prev = self._previous([item["watch_id"]]).get(item["watch_id"])
        res = fastlane.poll(item, prev, api_get)
        with lakebase.transaction() as conn:
            self._store_poll(conn, item, res, ctx, created, None, prev)
        if created:
            self.notifications(created)
        return res

    def fast_lane(self, ctx: dict, created: list, diffs_out: list, *, only: str | None = None) -> dict:
        """Every enabled watch item: API reads in parallel (no DB connection held; identical GETs — the SCIM
        ServicePrincipals pages — are fetched once per cycle), then ONE transaction for all state writes and alerts."""
        items = lakebase.app_query("SELECT watch_id, kind, target_type, target, label FROM watch_item WHERE enabled "
                                   + ("AND watch_id = %s " if only else "") + "ORDER BY kind DESC, added_at",
                                   (only,) if only else None)
        prev = self._previous()
        get = CycleGet(api_get)
        t_api = time.perf_counter()
        with ThreadPoolExecutor(max_workers=FAST_LANE_WORKERS, thread_name_prefix="pcc-fastlane") as pool:
            results = list(pool.map(lambda it: fastlane.poll(it, prev.get(it["watch_id"]), get), items))
        api_ms = round((time.perf_counter() - t_api) * 1000, 1)
        touched: list[str] = []
        with lakebase.transaction() as conn:
            for item, res in zip(items, results):
                self._store_poll(conn, item, res, ctx, created, touched, prev.get(item["watch_id"]))
            if touched:
                conn.execute("UPDATE fast_lane_state SET polled_at = now(), error = NULL WHERE watch_id = ANY(%s)", (touched,))
        timings, now = [], iso_ts(_now())
        for item, res in zip(items, results):
            timings.append({"watch_id": item["watch_id"], "kind": item["kind"], "target": item["target"],
                            "ms": res.get("ms"), "error": res.get("error"), "mode": res.get("mode"),
                            "coverage": res.get("coverage"), "reason": res.get("reason")})
            diffs_out += [{"watch_id": item["watch_id"], "kind": item["kind"], "target": item["target"], "at": now, **d}
                          for d in res.get("diffs") or []]
        return {"items": len(items), "errors": sum(1 for r in results if not r["ok"]),
                "audit_only": sum(1 for r in results if r.get("mode") == "audit_only"),
                "partial": sum(1 for r in results if r.get("coverage") == "service_principals"),
                "baselines": sum(1 for r in results if r["ok"] and r.get("baseline")),
                "changes": sum(len(r.get("diffs") or []) for r in results), "api_ms": api_ms,
                "api_calls": get.calls, "timings": timings}

    def _name_of(self, principal: str) -> str:
        from backend.remediation import context

        p = (principal or "").lower()
        if p in self._names:
            return self._names[p]
        led_name = context.scope_context().ledger.name_of(principal)
        return led_name or principal

    def _is_sandbox(self, d: dict, item: dict) -> bool:
        from backend.remediation import context

        led = context.scope_context().ledger
        if not led.usable:
            return False
        if item["kind"] == "uc_permissions":
            return str(item["target"]).lower() in led.uc_objects()
        if item["kind"] == "ws_acl":
            return str(item["target"]) in led.object_ids("SQL_WAREHOUSE", "JOB", "CLUSTER")
        if item["kind"] == "group_members":
            return led.group(str(item["target"])) is not None
        if item["kind"] == "sp_entitlements":
            return led.sp(str(d.get("principal"))) is not None
        return False

    def _diff_alert(self, conn: Any, item: dict, d: dict, res: dict, ctx: dict) -> dict | None:
        pol = ctx["policies"]
        broad = {x.lower() for x in ((pol.get("broad_grantees") or {}).get("names") or ["account users", "users"])}
        principal = str(d.get("principal") or "")
        kind = d["change_kind"]
        sens = None
        if kind == "GRANT":
            securable_type, resource = str(d.get("securable_type") or "").upper(), str(d.get("securable") or "")
            sensitive = rules.is_sensitive_privilege(d["privilege"], securable_type, pol.get("sensitive_privileges"))
            sens = sensitivity.classify(securable_type, resource, api_get) if sensitive else None
            resource_type = securable_type
            api = f"GET /api/2.1/unity-catalog/permissions/{securable_type.lower()}/{resource}"
        elif kind == "ACL_CHANGE":
            resource_type, resource = str(d.get("object_type") or ""), f"{d.get('object_type')}/{d.get('object_id')}"
            sensitive = rules.is_sensitive_level(d["privilege"], pol.get("sensitive_privileges"))
            api = f"GET /api/2.0/permissions/{resource}"
        elif kind == "ENTITLEMENT_ADD":
            resource_type, resource = "ENTITLEMENT", d["privilege"]
            sensitive = d["privilege"] in ("allow-cluster-create", "allow-instance-pool-create")
            api = "GET /api/2.0/preview/scim/v2/ServicePrincipals"
        elif kind in ("ADMIN_ADD", "GROUP_ADD"):
            resource_type, resource = "GROUP", str(d.get("group") or item["target"])
            sensitive = kind == "ADMIN_ADD"
            api = f"GET /api/2.0/preview/scim/v2/Groups ({resource})"
        else:
            return None
        event = {"change_kind": kind, "is_sensitive": sensitive, "broad_grantee": principal.lower() in broad,
                 "privileges": [d["privilege"]], "data_sensitivity": (sens or {}).get("data_sensitivity"),
                 "securable_type": resource_type, "principal_type": cat.principal_type_of(principal),
                 "group_relevant": kind in ("GROUP_ADD", "ADMIN_ADD")}   # a fast-lane-watched group is relevant by definition
        hit = rules.match(pol.get("alert_rules"), event)
        if hit is None:
            return None
        name = d.get("principal_name") or self._name_of(principal)
        who = f"{name} ({principal})" if name and name != principal else principal
        risk_class, impact = impact_text(kind, who, d["privilege"], resource, sens)
        now = _now()
        twin = store.find_audit_twin(conn, principal, resource, d["privilege"], now)
        evidence = {"watch_id": item["watch_id"], "watch_kind": item["kind"], "api": api, "diff": d,
                    "fingerprint_after": res["fingerprint"], "detected_by": "fast lane (platform API diff)",
                    "data_sensitivity": sens, "rule": hit}
        if twin is not None:
            ev = dict(twin["evidence"] or {})
            ev["fast_lane"] = evidence
            conn.execute("UPDATE alert SET evidence = %s, version = version + 1, updated_at = now() WHERE alert_id = %s",
                         (Jsonb(clean(ev)), twin["alert_id"]))
            store.add_event(conn, twin["alert_id"], ACTOR, "enriched", {"fast_lane": item["watch_id"]})
            return None
        alert = {
            # one key per OCCURRENCE: the previous poll's time identifies this transition (a duplicate detection of
            # the same change reads the same previous row); a later grant → revoke → re-grant gets a new key
            "dedupe_key": f"fl:{item['kind']}:{item['target']}:{principal.lower()}:{d['privilege']}:"
                          f"{res['fingerprint'][:12]}:{res.get('prev_polled_at') or 'first'}",
            "category": "security", "rule_id": hit["rule_id"], "severity": hit["severity"],
            "title": (f"{hit['title']}: {d['privilege']} → {name or principal}" if resource_type == "ENTITLEMENT" else
                      f"{hit['title']}: {d['privilege']} on {resource} → {name or principal}"),
            "identity": principal, "identity_type": cat.principal_type_of(principal), "resource_type": resource_type,
            "resource": resource, "privilege": d["privilege"], "granting_actor": store.PENDING_ACTOR, "event_time": None,
            "source": "fast_lane", "permission_source": "direct" if kind != "GROUP_ADD" else f"via group {resource}",
            "risk_class": risk_class, "impact": impact, "evidence": evidence, "is_sandbox": self._is_sandbox(d, item),
        }
        if kind == "ADMIN_ADD":
            alert["permission_source"] = "admin role (member of admins)"
        return store.insert_alert(conn, alert)

    # ---- 3. privilege events
    _EVENT_COLS = ("event_id, event_time, workspace_id, service_name, action_name, actor, actor_type, target_principal, "
                   "securable_type, securable, privileges_added, privileges_removed, change_kind, is_sensitive, status_code, "
                   "source_ip, request_params, is_sandbox, collected_at")

    def _new_events(self, table: str, cols: str, limit_ts: dt.datetime) -> tuple[list[dict], dict, dict]:
        """Rows past the cursor whose event_time is within the lookback (older backfill rows are skipped by SQL, and
        the cursor still moves past them). → (rows, old cursor, new cursor)."""
        cur = self._cursor(table)
        if not cur:
            cur = {"collected_at": iso_ts(_now() - dt.timedelta(minutes=BOOTSTRAP_LOOKBACK_MIN)), "event_id": "",
                   "bootstrap": True}
        args = (cur["collected_at"], cur.get("event_id") or "")
        rows = lakebase.serving_query(
            f"SELECT {cols} FROM {table} WHERE (collected_at, event_id) > (%s::timestamptz, %s) AND event_time >= %s "
            "ORDER BY collected_at, event_id LIMIT %s", (*args, limit_ts, MAX_EVENTS))
        if len(rows) >= MAX_EVENTS:
            new = {"collected_at": _cursor_ts(rows[-1]["collected_at"]), "event_id": rows[-1]["event_id"]}
        else:                                       # everything qualifying was read: jump past the skipped rows too
            head = lakebase.serving_query(
                f"SELECT collected_at, event_id FROM {table} WHERE (collected_at, event_id) > (%s::timestamptz, %s) "
                "ORDER BY collected_at DESC, event_id DESC LIMIT 1", args)
            new = ({"collected_at": _cursor_ts(head[0]["collected_at"]), "event_id": head[0]["event_id"]} if head
                   else {"collected_at": cur["collected_at"], "event_id": cur.get("event_id") or ""})
        return rows, cur, new

    def _classify(self, ev: dict, privs: list[str]) -> str | None:
        sens = sensitivity.classify(ev.get("securable_type"), ev.get("securable"), api_get if ev.get("is_sandbox") else None)
        return (sens or {}).get("data_sensitivity")

    def _relevance(self, pol: dict) -> tuning.Relevance:
        from backend.remediation import context

        try:
            ledger = context.scope_context().ledger
        except Exception:  # noqa: BLE001
            ledger = None
        return tuning.load_relevance(pol, ledger=ledger)

    def privilege_events(self, ctx: dict, created: list) -> dict:
        pol = ctx["policies"]
        limit_ts = tuning.cutoff(pol)
        rows, cur, new_cursor = self._new_events("privilege_events", self._EVENT_COLS, limit_ts)
        rel = ctx.get("relevance") or self._relevance(pol)
        ctx["relevance"] = rel
        groups: dict[tuple, list[tuple[dict, dict, list[str]]]] = {}
        enriched, matched = 0, 0
        suppressed: dict[str, int] = {}
        with lakebase.transaction() as conn:
            for ev in (x for raw in rows for x in expand_event(raw)):
                if ev.get("change_kind") == "GRANT" and ev.get("status_code") in (None, 200) \
                        and tuning.within(ev.get("event_time"), limit_ts):
                    hits = store.enrich_from_event(conn, ev, tuning.privileges_of(ev))
                    if hits:                      # the fast lane already raised it — the event names the actor
                        enriched += len(hits)
                        continue
                hit, _event, privs, why = tuning.decide(ev, policies=pol, rel=rel, limit=limit_ts, classify=self._classify)
                if hit is None:
                    suppressed[why or "no rule"] = suppressed.get(why or "no rule", 0) + 1
                    continue
                matched += 1
                catalog = str(ev.get("securable") or "").split(".")[0]
                key = (hit["rule_id"], ev.get("actor"), ev.get("target_principal"), catalog, ",".join(privs), ev.get("change_kind"))
                if ev.get("change_kind") in NEVER_BURST:
                    key = (*key, ev["event_id"])     # every admin grant is its own alert
                groups.setdefault(key, []).append((ev, hit, privs))
            for _key, evs in groups.items():
                a = self._event_alert(conn, evs)
                if a is not None:
                    created.append(a)
        if rows or new_cursor != {k: cur.get(k) for k in ("collected_at", "event_id")} or cur.get("bootstrap"):
            self._set_cursor("privilege_events", new_cursor)
        return {"events": len(rows), "matched": matched, "alerts": sum(1 for _ in groups), "enriched": enriched,
                "suppressed": suppressed, "lookback_h": tuning.lookback_hours(pol), "cursor": new_cursor["collected_at"],
                "relevance_basis": clean(rel.basis)}

    def _event_alert(self, conn: Any, evs: list[tuple[dict, dict, list[str]]]) -> dict | None:
        ev, hit, privs = evs[0]
        principal = str(ev.get("target_principal") or "")
        resource = str(ev.get("securable") or "")
        burst = len(evs) >= BURST_MIN
        ids = [e[0]["event_id"] for e in evs]
        name = self._name_of(principal)
        who = f"{name} ({principal})" if name and name != principal else principal
        privilege = ", ".join(privs) or None
        risk_class, impact = impact_text(str(ev.get("change_kind")), who, privs[0] if privs else "", resource, None)
        kind = str(ev.get("change_kind") or "")
        evidence = {"event_id": ev["event_id"], "service_name": ev.get("service_name"), "action_name": ev.get("action_name"),
                    "actor_type": ev.get("actor_type"), "source_ip": ev.get("source_ip"), "status_code": ev.get("status_code"),
                    "request_params": loads(ev.get("request_params"), ev.get("request_params")), "rule": hit,
                    "detected_by": "audit log (pcc_serving.privilege_events)"}
        if burst:
            evidence.update({"burst": True, "event_count": len(evs), "event_ids": ids[:500],
                             "first_event_time": clean(evs[0][0]["event_time"]), "last_event_time": clean(evs[-1][0]["event_time"]),
                             "securables": sorted({str(e[0].get("securable")) for e in evs})[:50]})
            resource_label = f"{len(evs)} securables in {resource.split('.')[0]}"
            dedupe = "pe-burst:" + hashlib.sha1(",".join(sorted(ids)).encode()).hexdigest()
        else:
            resource_label = resource
            dedupe = f"pe:{ev['event_id']}" + (f":{ev['_member']}" if ev.get("_member") else "")
        if ev.get("_normalised_from"):
            evidence["normalised_from"] = ev["_normalised_from"]
        if ev.get("_member"):
            evidence["members_in_event"] = ev["_members"]
        if hit.get("floor"):
            evidence["rule_floor"] = "built-in: an admin grant always raises a critical alert (no policy rule matched)"
        alert = {
            "dedupe_key": dedupe, "category": "security", "rule_id": hit["rule_id"], "severity": hit["severity"],
            "title": f"{hit['title']}: {privilege or kind} on {resource_label} → {name or principal}"
                     + (f" ({len(evs)} events)" if burst else ""),
            "identity": principal, "identity_type": cat.principal_type_of(principal),
            "resource_type": ev.get("securable_type"), "resource": resource, "privilege": privilege,
            "granting_actor": ev.get("actor"), "event_time": ev.get("event_time"), "source": "audit",
            "permission_source": {"ADMIN_ADD": "admin role", "GROUP_ADD": f"via group {resource}",
                                  "OWNER_CHANGE": "ownership"}.get(kind, "direct"),
            "risk_class": risk_class, "impact": impact, "evidence": evidence, "is_sandbox": bool(ev.get("is_sandbox")),
        }
        return store.insert_alert(conn, alert)

    def retire_once(self, ctx: dict) -> dict:
        """The one-time retirement of backfill / below-threshold alerts (``tuning.retire_backfill``), once per
        deployment: a marker in poller_status.state.retirements makes every later start a no-op."""
        if tuning.already_done():
            self._retirement_checked = True
            return {"skipped": "already done"}
        rel = self._relevance(ctx["policies"])
        ctx["relevance"] = rel
        out = tuning.retire_backfill(ctx["policies"], rel=rel)
        tuning.mark_done(out)
        self._retirement_checked = True
        return out

    # ---- 4. provisioning events
    def provisioning_events(self, ctx: dict, created: list) -> dict:
        th = ctx["policies"].get("cost_alert_thresholds") or {}
        if th.get("provisioning_unusual") is False:
            return {"events": 0, "note": "provisioning alerts disabled by policy"}
        cols = ("event_id, event_time, workspace_id, actor, action_name, resource_type, resource_id, resource_name, "
                "size_label, is_gpu, est_hourly_cost, is_unusual, is_sandbox, collected_at")
        rows, cur, new_cursor = self._new_events("provisioning_events", cols, tuning.cutoff(ctx["policies"]))
        n = 0
        with lakebase.transaction() as conn:
            for ev in rows:
                if not ev.get("is_unusual"):
                    continue
                sev = (th.get("provisioning_gpu_severity") or "high") if ev.get("is_gpu") else "medium"
                cost = ev.get("est_hourly_cost")
                why = "GPU" if ev.get("is_gpu") else "unusual size or first-time provisioner"
                alert = {
                    "dedupe_key": f"prov:{ev['event_id']}", "category": "cost", "rule_id": "ALR-COST-PROV",
                    "severity": sev, "title": f"Unusual provisioning ({why}): {ev.get('action_name')} "
                                              f"{ev.get('resource_type')} {ev.get('resource_name') or ev.get('resource_id')}",
                    "identity": ev.get("actor"), "identity_type": cat.principal_type_of(str(ev.get("actor") or "")),
                    "resource_type": ev.get("resource_type"), "resource": ev.get("resource_id"),
                    "privilege": ev.get("size_label"), "granting_actor": ev.get("actor"), "event_time": ev.get("event_time"),
                    "source": "provisioning", "permission_source": "direct", "risk_class": "cost",
                    "impact": (f"{ev.get('size_label') or 'compute'} — est. ${float(cost):,.2f}/h (estimate from list price)"
                               if cost is not None else f"{ev.get('size_label') or 'compute'} — hourly cost unknown (no list price)"),
                    "evidence": {k: clean(v) for k, v in ev.items()} | {"basis": "estimate (list price × size)"},
                    "is_sandbox": bool(ev.get("is_sandbox")),
                }
                a = store.insert_alert(conn, alert)
                if a is not None:
                    created.append(a)
                    n += 1
        if rows or new_cursor != {k: cur.get(k) for k in ("collected_at", "event_id")} or cur.get("bootstrap"):
            self._set_cursor("provisioning_events", new_cursor)
        return {"events": len(rows), "alerts": n}

    # ---- 5. cost candidates (backend-cost)
    def cost_candidates(self, created: list) -> dict:
        try:
            from backend.cost.alerts import cost_alert_candidates  # type: ignore[import-not-found]
        except ImportError:
            return {"available": False, "note": "backend.cost.alerts not installed"}
        cands = cost_alert_candidates() or []
        limit_ts = tuning.cutoff(self._policies())
        n, old = 0, 0
        with lakebase.transaction() as conn:
            for c in cands:
                if not c.get("dedupe_key") or c.get("severity") not in store.SEVERITIES:
                    continue
                if c.get("event_time") and not tuning.within(c["event_time"], limit_ts, day_granular=True):
                    old += 1                        # outside the alert lookback (a daily figure counts from its day's end)
                    continue
                a = store.insert_alert(conn, {**c, "category": "cost", "source": c.get("source") or "cost_rule",
                                              "granting_actor": c.get("granting_actor"),
                                              "permission_source": c.get("permission_source")})
                if a is not None:
                    created.append(a)
                    n += 1
        return {"available": True, "candidates": len(cands), "alerts": n, "older_than_lookback": old}

    # ---- 6. notifications
    def notifications(self, created: list) -> dict:
        if not created:
            return {"in_app": 0}
        with lakebase.transaction() as conn:
            return store.notify(conn, created)

    # ---- 7. sweeps
    def sweeps(self) -> dict:
        from backend.remediation import service

        out = {"expired": 0}
        if not get_settings().kiosk:
            out["expired"] = service.expire_due()
            out.update(service.sweep_executing())
        return out

    # ---- status
    def status(self) -> dict:
        rows = []
        try:
            rows = lakebase.app_query("SELECT name, last_run_at, last_ok_at, last_error, runs, leader, state, interval_s, "
                                      "leader_since FROM poller_status WHERE name = %s", (NAME,))
        except Exception as exc:  # noqa: BLE001
            return {"status": "unknown", "error": str(getattr(exc, "detail", exc))[:200], "running_here": self.running,
                    "leader_here": self.leader}
        r = rows[0] if rows else {}
        interval = int(r.get("interval_s") or DEFAULT_INTERVAL_S)
        last_ok = r.get("last_ok_at")
        if not r.get("last_run_at"):
            st = "not_started"
        elif last_ok and (_now() - last_ok).total_seconds() <= 3 * interval:
            st = "ok" if not r.get("last_error") else "degraded"
        elif r.get("last_error"):
            st = "error"
        else:
            st = "stale"
        coverage: dict[str, int] = {"fast_lane": 0, "fast_lane_partial": 0, "audit_only": 0, "error": 0, "not_polled": 0}
        try:
            for c in lakebase.app_query(
                    "SELECT CASE WHEN s.watch_id IS NULL THEN 'not_polled' WHEN s.error IS NOT NULL THEN 'error' "
                    "WHEN s.mode = 'audit_only' THEN 'audit_only' WHEN s.coverage = 'service_principals' "
                    "THEN 'fast_lane_partial' ELSE 'fast_lane' END AS k, count(*) AS n FROM watch_item w "
                    "LEFT JOIN fast_lane_state s ON s.watch_id = w.watch_id WHERE w.enabled GROUP BY 1"):
                coverage[c["k"]] = int(c["n"])
        except Exception as exc:  # noqa: BLE001
            log.info("coverage summary failed: %s", exc)
        return {"status": st, "interval_s": interval, "leader": r.get("leader"), "leader_here": self.leader,
                "running_here": self.running, "runs": r.get("runs"), "last_run_at": clean(r.get("last_run_at")),
                "last_ok_at": clean(last_ok), "last_error": r.get("last_error"), "coverage": coverage,
                "audit_path": fastlane.AUDIT_PATH,
                "last_cycle": (r.get("state") or {}).get("last_cycle"),
                "last_diffs": (r.get("state") or {}).get("last_diffs") or [],
                "cursors": (r.get("state") or {}).get("cursors") or {}}


POLLER = Poller()


def run_now(wait_s: float = 90.0) -> dict:
    """``POST /api/alerts/poller/run``: run a cycle here if this process leads (or no one does)."""
    if POLLER.leader or POLLER.elect():
        return POLLER.run_cycle()
    from backend.core.errors import Conflict

    st = POLLER.status()
    raise Conflict(f"another instance ({st.get('leader')}) is the poller leader — its next cycle runs within "
                   f"{st.get('interval_s')} s", code="not_leader", extra={"leader": st.get("leader")})


def start() -> None:
    if os.environ.get("PCC_DISABLE_POLLER", "").lower() in ("1", "true"):
        log.info("alerts poller disabled (PCC_DISABLE_POLLER)")
        return
    POLLER.start()
