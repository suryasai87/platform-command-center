"""Optimisation recommendation rules + savings maths (pure Python; analyze.py feeds them real telemetry).

Every recommendation carries `evidence` (the measured inputs), `est_monthly_savings` (basis = estimate, or None when
the data cannot support a number — then `savings_basis` says why) and an action from contracts/actions.md.
Savings are conservative and never double-count one resource: time-based rules on a resource are mutually exclusive
(precedence below) and size-based rules only count the spend the time-based rule leaves.

    cluster    NO_AUTOTERMINATION | LONG_AUTOTERMINATION | IDLE_CLUSTER   (by autotermination setting)
               then UNDERUTILIZED_CLUSTER on the remaining spend; OLD_RUNTIME advisory
    warehouse  IDLE_WAREHOUSE > WAREHOUSE_AUTOSTOP_HIGH, then OVERSIZED_WAREHOUSE on the remaining spend
    job        FAILED_JOB_SPEND, ALL_PURPOSE_FOR_JOBS
    serving    IDLE_SERVING_ENDPOINT
    workspace  UNTAGGED_SPEND (allocation gap, no saving)
"""
from __future__ import annotations

import datetime as dt
import hashlib
import math
from typing import Iterable, Optional, Sequence

from . import model

MONTH_FACTOR_7D = 30.0 / 7.0
ALL_PURPOSE_SOURCES = frozenset({"UI", "API"})

DEFAULT_THRESHOLDS: dict = {
    "idle_cpu_pct": 10.0,                 # avg CPU (user+system) below this = idle hour (an idle Spark driver sits ~5–8 %)
    "idle_cluster_min_hours": 4.0,        # recoverable idle hours / 7 d before IDLE_CLUSTER fires
    "recommended_autotermination_mins": 60,
    "long_autotermination_mins": 120,
    "underutilized_avg_cpu_pct": 20.0,
    "underutilized_p95_cpu_pct": 40.0,
    "underutilized_min_hours": 10.0,
    "underutilized_target_p95_pct": 60.0,
    "idle_warehouse_min_hours": 4.0,      # running cluster-hours / 7 d
    "idle_warehouse_share": 0.5,          # idle running hours / running hours
    "autostop_high_mins_serverless": 10,
    "autostop_high_mins_classic": 30,
    "recommended_autostop_mins_serverless": 5,
    "recommended_autostop_mins_classic": 10,
    "oversized_min_size": "Small",
    "oversized_min_queries": 50,
    "oversized_p95_ms": 5000,
    "oversized_realisation": 0.5,         # half the per-hour saving is assumed lost to longer query runtimes
    "failed_job_min_cost": 5.0,           # $ / 30 d
    "failed_job_pause_share": 0.9,
    "all_purpose_job_min_cost": 5.0,
    "serving_idle_min_cost_7d": 1.0,
    "serving_always_on_hour_share": 0.9,
    "old_runtime_below_major": 14,        # DBR 13.3 LTS reached end of support 2026-08 (LTS = 3 years)
    "untagged_min_cost_30d": 100.0,
    "untagged_min_share": 0.2,
}

_SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def thresholds(overrides: Optional[dict] = None) -> dict:
    t = dict(DEFAULT_THRESHOLDS)
    for k, v in (overrides or {}).items():
        if k in t and v is not None:
            t[k] = type(t[k])(v) if not isinstance(t[k], str) else str(v)
    return t


def rec_id(rec_type: str, workspace_id: Optional[str], resource_type: str, resource_id: Optional[str]) -> str:
    return hashlib.sha1(f"{rec_type}|{workspace_id}|{resource_type}|{resource_id}".encode()).hexdigest()


def severity_for(savings: Optional[float], floor: str = "low") -> str:
    s = "low"
    if savings is not None:
        s = "high" if savings >= 500 else "medium" if savings >= 100 else "low"
    return s if _SEV_ORDER[s] >= _SEV_ORDER[floor] else floor


def _money(x: Optional[float]) -> str:
    return "n/a" if x is None else f"${x:,.2f}"


def _rec(rec_type, *, resource_type, resource_id, resource_name, workspace_id, owner, title, evidence, savings,
         basis, action_type, action_params, is_sandbox, floor="low") -> dict:
    savings = None if savings is None else round(max(float(savings), 0.0), 2)
    rid = rec_id(rec_type, workspace_id, resource_type, resource_id)
    if action_type == "submit_for_review":
        action_params = {"subject": rid, **(action_params or {})}
    return {
        "rec_id": rid,
        "rec_type": rec_type,
        "severity": severity_for(savings, floor),
        "title": title,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "resource_name": resource_name,
        "workspace_id": workspace_id,
        "owner": owner,
        "evidence": evidence,
        "est_monthly_savings": savings,
        "savings_basis": basis,
        "action_type": action_type,
        "action_params": action_params,
        "is_sandbox": bool(is_sandbox),
    }


# ───────────────────────────────────────────────────────────────── clusters ──
def idle_stretches(hourly: Sequence[tuple], idle_cpu_pct: float) -> list[float]:
    """Lengths (hours) of contiguous runs of idle running hours.

    `hourly` = (hour start, avg CPU %[, running fraction of the hour]) for running hours only; a missing hour (cluster
    not running) or a busy hour ends a run. A partially-running hour contributes its fraction (default 1)."""
    runs: list[float] = []
    cur, prev = 0.0, None
    for item in sorted(hourly, key=lambda t: t[0]):
        hour, cpu = item[0], item[1]
        frac = float(item[2]) if len(item) > 2 and item[2] is not None else 1.0
        contiguous = prev is not None and (hour - prev) == dt.timedelta(hours=1)
        if cur and not contiguous:  # a gap (cluster stopped) ends the current idle run
            runs.append(round(cur, 4))
            cur = 0.0
        if cpu is not None and cpu < idle_cpu_pct:
            cur += min(max(frac, 0.0), 1.0)
        elif cur:
            runs.append(round(cur, 4))
            cur = 0.0
        prev = hour
    if cur:
        runs.append(round(cur, 4))
    return runs


def recoverable_hours(stretches: Iterable[float], keep_hours: float, cap_hours: Optional[float] = None) -> float:
    """Σ max(0, min(len, cap) − keep): idle hours an autotermination of `keep_hours` would have cut (a cluster with
    autotermination `cap_hours` already stops after that long, so hours beyond the cap are not counted)."""
    total = 0.0
    for n in stretches:
        length = float(n) if cap_hours is None else min(float(n), cap_hours)
        total += max(0.0, length - keep_hours)
    return total


def cluster_cost_per_hour(c: dict) -> Optional[float]:
    billed, hours = model.safe_float(c.get("billed_7d")), model.safe_float(c.get("running_hours_7d"))
    if not billed or not hours or hours <= 0:
        return None
    return billed / hours


def cluster_recs(c: dict, t: dict) -> list[dict]:
    out: list[dict] = []
    source = (c.get("cluster_source") or "").upper()
    if source not in ALL_PURPOSE_SOURCES:
        return out  # job / pipeline clusters are ephemeral — their spend is handled through the job
    at = c.get("autotermination_minutes")
    at = None if at is None else int(at)
    hourly = c.get("hourly") or []
    stretches = idle_stretches(hourly, t["idle_cpu_pct"])
    idle_h = float(sum(stretches))
    rate = cluster_cost_per_hour(c)
    rec_mins = int(t["recommended_autotermination_mins"])
    base_ev = {
        "cluster_source": source, "state": c.get("state"), "autotermination_minutes": at,
        "node_type": c.get("node_type"), "num_workers": c.get("num_workers"), "dbr_version": c.get("dbr_version"),
        "running_hours_7d": round(float(c.get("running_hours_7d") or 0), 2), "idle_hours_7d": idle_h,
        "idle_stretches_h": stretches[:20], "avg_cpu_pct": c.get("avg_cpu_pct"), "p95_cpu_pct": c.get("p95_cpu_pct"),
        "billed_7d": c.get("billed_7d"), "billed_30d": c.get("billed_30d"),
        "cost_per_running_hour": None if rate is None else round(rate, 4),
        "idle_definition": f"hour with avg CPU (user+system) < {t['idle_cpu_pct']:g} % (system.compute.node_timeline)",
    }
    common = dict(resource_type="CLUSTER", resource_id=c["cluster_id"], resource_name=c.get("cluster_name"),
                  workspace_id=c.get("workspace_id"), owner=c.get("owner"), is_sandbox=c.get("is_sandbox"))
    time_savings = 0.0
    if at == 0:
        rec_h = recoverable_hours(stretches, rec_mins / 60.0)
        sav = None if rate is None or not hourly else rec_h * rate * MONTH_FACTOR_7D
        basis = (f"estimate: {rec_h:.1f} idle h in 7 d beyond a {rec_mins}-min autotermination "
                 f"(Σ max(0, idle stretch − {rec_mins / 60:g} h)) × 30/7 × {_money(rate)}/h realised billed cost per "
                 f"running hour (system.billing.cost, 7 d)") if sav is not None else \
            "not quantified — no utilisation telemetry (node_timeline) for this cluster in 7 d"
        out.append(_rec("NO_AUTOTERMINATION", title=f"All-purpose cluster '{c.get('cluster_name')}' never auto-terminates",
                        evidence={**base_ev, "recoverable_idle_hours_7d": round(rec_h, 2)}, savings=sav, basis=basis,
                        action_type="cluster_set_autotermination",
                        action_params={"cluster_id": c["cluster_id"], "minutes": rec_mins},
                        floor="medium" if (c.get("state") == "RUNNING") else "low", **common))
        time_savings = sav or 0.0
    elif at is not None and at > int(t["long_autotermination_mins"]):
        rec_h = recoverable_hours(stretches, rec_mins / 60.0, cap_hours=at / 60.0)
        sav = None if rate is None or not hourly else rec_h * rate * MONTH_FACTOR_7D
        basis = (f"estimate: {rec_h:.1f} idle h in 7 d between a {rec_mins}-min and the current {at}-min "
                 f"autotermination (Σ max(0, min(stretch, {at / 60:g} h) − {rec_mins / 60:g} h)) × 30/7 × "
                 f"{_money(rate)}/h realised billed cost per running hour") if sav is not None else \
            "not quantified — no utilisation telemetry (node_timeline) for this cluster in 7 d"
        out.append(_rec("LONG_AUTOTERMINATION",
                        title=f"Cluster '{c.get('cluster_name')}' auto-terminates only after {at} min",
                        evidence={**base_ev, "recoverable_idle_hours_7d": round(rec_h, 2)}, savings=sav, basis=basis,
                        action_type="cluster_set_autotermination",
                        action_params={"cluster_id": c["cluster_id"], "minutes": rec_mins}, **common))
        time_savings = sav or 0.0
    elif at is not None and at > 0 and hourly and rate is not None:
        keep = max(at / 60.0, 1.0)  # hourly CPU cannot resolve idle gaps shorter than an hour — be conservative
        rec_h = recoverable_hours(stretches, keep)
        if rec_h >= float(t["idle_cluster_min_hours"]):
            sav = rec_h * rate * MONTH_FACTOR_7D
            running = c.get("state") == "RUNNING"
            out.append(_rec("IDLE_CLUSTER",
                            title=f"Cluster '{c.get('cluster_name')}' stays up at idle CPU beyond its {at}-min autotermination",
                            evidence={**base_ev, "recoverable_idle_hours_7d": round(rec_h, 2)}, savings=sav,
                            basis=(f"estimate: {rec_h:.1f} idle h in 7 d beyond max({at} min autotermination, 1 h) per "
                                   f"idle stretch (low-CPU activity keeps it alive) × 30/7 × {_money(rate)}/h realised "
                                   "billed cost per running hour"),
                            action_type="cluster_terminate" if running else "submit_for_review",
                            action_params={"cluster_id": c["cluster_id"]} if running else
                            {"note": "idle cluster kept alive by low-CPU activity — review attached notebooks/jobs"},
                            **common))
            time_savings = sav
    # size: multi-node, consistently low CPU
    workers = c.get("num_workers")
    workers = int(workers) if workers is not None else int(c.get("autoscale_max") or 0)
    run_h = float(c.get("running_hours_7d") or 0)
    avg, p95 = model.safe_float(c.get("avg_cpu_pct")), model.safe_float(c.get("p95_cpu_pct"))
    billed30 = model.safe_float(c.get("billed_30d"), 0.0)
    if (workers >= 2 and run_h >= float(t["underutilized_min_hours"]) and avg is not None and p95 is not None
            and avg < float(t["underutilized_avg_cpu_pct"]) and p95 < float(t["underutilized_p95_cpu_pct"])):
        new = max(1, math.ceil(workers * p95 / float(t["underutilized_target_p95_pct"])))
        if new < workers:
            remaining = max(billed30 - time_savings, 0.0)
            share = workers / (workers + 1.0)
            sav = remaining * share * (1.0 - new / workers)
            autoscale = c.get("num_workers") is None
            out.append(_rec("UNDERUTILIZED_CLUSTER",
                            title=f"Cluster '{c.get('cluster_name')}' averages {avg:.0f} % CPU on {workers} workers",
                            evidence={**base_ev, "workers": workers, "recommended_workers": new},
                            savings=sav,
                            basis=(f"estimate: 30-day billed {_money(billed30)} minus time-based saving "
                                   f"{_money(time_savings)} × worker share {workers}/{workers + 1} × (1 − {new}/{workers}) — "
                                   f"workers sized so p95 CPU {p95:.0f} % → ≤ {t['underutilized_target_p95_pct']:g} %"),
                            action_type="cluster_resize",
                            action_params={"cluster_id": c["cluster_id"],
                                           **({"autoscale": {"min_workers": min(int(c.get("autoscale_min") or 1), new),
                                                             "max_workers": new}} if autoscale else {"num_workers": new})},
                            **common))
    major = model.dbr_major(c.get("dbr_version"))
    active = (c.get("state") == "RUNNING") or billed30 > 0
    if major is not None and major < int(t["old_runtime_below_major"]) and active:
        out.append(_rec("OLD_RUNTIME", title=f"Cluster '{c.get('cluster_name')}' runs end-of-support DBR {c.get('dbr_version')}",
                        evidence={**base_ev, "dbr_major": major, "minimum_supported_major": t["old_runtime_below_major"]},
                        savings=None,
                        basis=("not quantified — advisory: runtimes below "
                               f"{t['old_runtime_below_major']}.x are past end of support (security fixes); newer "
                               "runtimes/Photon are usually faster but the gain is workload-specific"),
                        action_type="submit_for_review",
                        action_params={"note": f"upgrade from DBR {c.get('dbr_version')}"}, floor="medium", **common))
    return out


# ───────────────────────────────────────────────────────────────── warehouses ──
def warehouse_rate(w: dict) -> tuple[Optional[float], str]:
    """($ per DBU, label): realised billed $/DBU of this warehouse (30 d), its SKU list price, or the list price of the
    workspace's main SQL SKU (a warehouse that has not been billed yet)."""
    r = model.realised_rate(model.safe_float(w.get("billed_30d")), model.safe_float(w.get("dbu_30d")))
    if r is not None:
        return r, "realised billed $/DBU of this warehouse (30 d)"
    lp = model.safe_float(w.get("list_price_per_dbu"))
    if lp is not None:
        return lp, "list $/DBU of its SKU"
    fb = model.safe_float(w.get("fallback_list_price_per_dbu"))
    if fb is not None:
        return fb, "list $/DBU of the workspace's SQL SKU (not billed yet)"
    return None, "no price"


def warehouse_hourly_cost(w: dict) -> tuple[Optional[float], str]:
    """($ per running cluster-hour, label): measured billed_7d / running_hours_7d when the warehouse ran ≥ 0.5 h,
    else the size table (DBU/h) × $/DBU."""
    billed7, run_h = model.safe_float(w.get("billed_7d")), model.safe_float(w.get("running_hours_7d"))
    if billed7 and billed7 > 0 and run_h and run_h >= 0.5:
        return billed7 / run_h, "measured: 7-day billed ÷ running hours (warehouse_events)"
    dbu_h = model.warehouse_dbu_per_hour(w.get("size"))
    rate, label = warehouse_rate(w)
    if dbu_h is None or rate is None:
        return None, "no price"
    return dbu_h * rate, f"{dbu_h:g} DBU/h ({w.get('size')}) × ${rate:.2f}/DBU ({label})"


def autostop_running_hours(intervals: Sequence[tuple[dt.datetime, dt.datetime]], auto_stop_mins: float) -> float:
    """Running hours of a warehouse that serves `intervals` (query start, end) and stops `auto_stop_mins` after the
    last activity: Σ over sessions (merged [start, end + auto_stop]) of their length. Start-up time is ignored."""
    tail = dt.timedelta(minutes=float(auto_stop_mins))
    total = dt.timedelta()
    cur_s = cur_e = None
    for s0, e0 in sorted((s, max(e or s, s)) for s, e in intervals):
        e1 = e0 + tail
        if cur_s is None or s0 > cur_e:
            if cur_s is not None:
                total += cur_e - cur_s
            cur_s, cur_e = s0, e1
        else:
            cur_e = max(cur_e, e1)
    if cur_s is not None:
        total += cur_e - cur_s
    return total.total_seconds() / 3600.0


def warehouse_recs(w: dict, t: dict) -> list[dict]:
    out: list[dict] = []
    size = w.get("size")
    dbu_h = model.warehouse_dbu_per_hour(size)
    rate, rate_label = warehouse_rate(w)
    hourly_cost, hourly_label = warehouse_hourly_cost(w)
    serverless = bool(w.get("is_serverless"))
    auto_stop = w.get("auto_stop_mins")
    auto_stop = None if auto_stop is None else int(auto_stop)
    high = int(t["autostop_high_mins_serverless"] if serverless else t["autostop_high_mins_classic"])
    rec_stop = int(t["recommended_autostop_mins_serverless"] if serverless else t["recommended_autostop_mins_classic"])
    run_h = float(w.get("running_hours_7d") or 0)
    idle_h = float(w.get("idle_running_hours_7d") or 0)
    sessions = int(w.get("sessions_7d") or 0)
    billed30 = model.safe_float(w.get("billed_30d"), 0.0)
    billed7 = model.safe_float(w.get("billed_7d"))
    cap = None if not billed7 or billed7 <= 0 else billed7 * MONTH_FACTOR_7D  # never save more than it costs
    ev = {"size": size, "dbu_per_hour": dbu_h, "rate_per_dbu": None if rate is None else round(rate, 4),
          "rate_basis": rate_label, "cost_per_running_hour": None if hourly_cost is None else round(hourly_cost, 4),
          "cost_per_running_hour_basis": hourly_label, "auto_stop_mins": auto_stop, "state": w.get("state"),
          "serverless": serverless, "running_hours_7d": round(run_h, 2), "idle_running_hours_7d": round(idle_h, 2),
          "sessions_7d": sessions, "query_count_7d": w.get("query_count_7d"), "billed_7d": billed7,
          "billed_30d": round(billed30, 2),
          "idle_definition": "running time inside clock hours with no query (warehouse_events × query.history)"}
    common = dict(resource_type="SQL_WAREHOUSE", resource_id=w["warehouse_id"], resource_name=w.get("name"),
                  workspace_id=w.get("workspace_id"), owner=w.get("owner"), is_sandbox=w.get("is_sandbox"))

    def capped(x):
        return x if (x is None or cap is None) else min(x, cap)
    time_savings = 0.0
    tail_h = sessions * (auto_stop or 0) / 60.0
    recoverable = max(0.0, idle_h - tail_h)
    idle_fired = False
    if (run_h >= float(t["idle_warehouse_min_hours"]) and run_h > 0 and idle_h / run_h >= float(t["idle_warehouse_share"])
            and recoverable > 0 and hourly_cost is not None):
        sav = capped(recoverable * MONTH_FACTOR_7D * hourly_cost)
        running = w.get("state") == "RUNNING"
        if running:
            action, params = "warehouse_stop", {"warehouse_id": w["warehouse_id"]}
        elif auto_stop is not None and (auto_stop == 0 or auto_stop > rec_stop):
            action, params = "warehouse_set_autostop", {"warehouse_id": w["warehouse_id"], "auto_stop_mins": rec_stop}
        else:
            action, params = "submit_for_review", {"note": "warehouse kept running without queries — find the client"}
        out.append(_rec("IDLE_WAREHOUSE",
                        title=f"SQL warehouse '{w.get('name')}' ran {idle_h:.1f} h of {run_h:.1f} h with no queries (7 d)",
                        evidence={**ev, "recoverable_idle_hours_7d": round(recoverable, 2)}, savings=sav,
                        basis=(f"estimate: ({idle_h:.1f} idle h − {sessions} sessions × {auto_stop or 0} min auto-stop "
                               f"tail) = {recoverable:.1f} h × 30/7 × {_money(hourly_cost)}/h ({hourly_label})"),
                        action_type=action, action_params=params, **common))
        time_savings = sav or 0.0
        idle_fired = True
    if not idle_fired and auto_stop is not None and (auto_stop == 0 or auto_stop > high):
        sim_now, sim_rec = w.get("sim_hours_current"), w.get("sim_hours_recommended")
        if sim_now is not None and sim_rec is not None:
            saved_h = max(0.0, float(sim_now) - float(sim_rec))
            how = (f"replaying {w.get('query_count_7d') or 0} queries of 7 d (system.query.history): running time "
                   f"{float(sim_now):.2f} h with {auto_stop or 'no'}-min auto-stop vs {float(sim_rec):.2f} h with "
                   f"{rec_stop} min = {saved_h:.2f} h saved")
        elif auto_stop == 0:
            saved_h = max(0.0, idle_h - sessions * rec_stop / 60.0)
            how = f"auto-stop disabled — {saved_h:.2f} idle h in 7 d beyond a {rec_stop}-min auto-stop"
        else:
            saved_h = sessions * (auto_stop - rec_stop) / 60.0
            how = (f"{sessions} sessions in 7 d × ({auto_stop} − {rec_stop}) min idle tail per session = {saved_h:.2f} h")
        if saved_h == 0:
            sav = 0.0
            basis = f"estimate: {how} → $0 now" + (" (no sessions in 7 d)" if sessions == 0 else "")
        elif hourly_cost is None:
            sav = None
            basis = f"not quantified — no price for this warehouse; {how}"
        else:
            sav = capped(saved_h * MONTH_FACTOR_7D * hourly_cost)
            basis = f"estimate: {how} × 30/7 × {_money(hourly_cost)}/h ({hourly_label})"
        out.append(_rec("WAREHOUSE_AUTOSTOP_HIGH",
                        title=(f"SQL warehouse '{w.get('name')}' never auto-stops" if auto_stop == 0 else
                               f"SQL warehouse '{w.get('name')}' auto-stops after {auto_stop} min (recommended {rec_stop})"),
                        evidence={**ev, "recommended_auto_stop_mins": rec_stop, "threshold_mins": high,
                                  "simulated_hours_current": sim_now, "simulated_hours_recommended": sim_rec},
                        savings=sav, basis=basis, action_type="warehouse_set_autostop",
                        action_params={"warehouse_id": w["warehouse_id"], "auto_stop_mins": rec_stop}, **common))
        time_savings = sav or 0.0
    smaller = model.smaller_warehouse_size(size)
    qc = int(w.get("query_count_7d") or 0)
    p95 = model.safe_float(w.get("p95_exec_ms"))
    remaining = max(billed30 - time_savings, 0.0)
    if (smaller and dbu_h and model.size_at_least(size, t["oversized_min_size"]) and qc >= int(t["oversized_min_queries"])
            and p95 is not None and p95 < float(t["oversized_p95_ms"]) and int(w.get("queued_queries_7d") or 0) == 0
            and int(w.get("spill_queries_7d") or 0) == 0 and remaining > 0):
        ratio = model.warehouse_dbu_per_hour(smaller) / dbu_h
        sav = remaining * (1.0 - ratio) * float(t["oversized_realisation"])
        out.append(_rec("OVERSIZED_WAREHOUSE",
                        title=f"SQL warehouse '{w.get('name')}' ({size}) could run one size smaller ({smaller})",
                        evidence={**ev, "p95_exec_ms": p95, "queued_queries_7d": 0, "spill_queries_7d": 0,
                                  "recommended_size": smaller},
                        savings=sav,
                        basis=(f"estimate: (30-day billed {_money(billed30)} − time-based saving {_money(time_savings)}) × "
                               f"(1 − {model.warehouse_dbu_per_hour(smaller):g}/{dbu_h:g} DBU/h) × "
                               f"{t['oversized_realisation']:g} (half assumed lost to longer runtimes); p95 query "
                               f"{p95 / 1000:.1f} s, no queueing or spill in {qc} queries (7 d)"),
                        action_type="warehouse_resize",
                        action_params={"warehouse_id": w["warehouse_id"], "cluster_size": smaller}, **common))
    return out


# ───────────────────────────────────────────────────────────────── jobs ──
def job_recs(j: dict, t: dict) -> list[dict]:
    out: list[dict] = []
    common = dict(resource_type="JOB", resource_id=str(j["job_id"]), resource_name=j.get("job_name"),
                  workspace_id=j.get("workspace_id"), owner=j.get("run_as") or j.get("creator"),
                  is_sandbox=j.get("is_sandbox"))
    runs, failed = int(j.get("runs") or 0), int(j.get("failed_runs") or 0)
    failed_cost = model.safe_float(j.get("failed_run_cost"), 0.0)
    share = (failed / runs) if runs else 0.0
    ev = {"runs_30d": runs, "failed_runs_30d": failed, "failure_share": round(share, 3),
          "billed_cost_30d": j.get("billed_cost"), "failed_run_cost_30d": round(failed_cost, 2),
          "compute_kind": j.get("compute_kind"), "has_schedule": j.get("has_schedule"),
          "schedule_paused": j.get("schedule_paused"), "last_run_at": j.get("last_run_at")}
    if failed_cost >= float(t["failed_job_min_cost"]) and failed > 0:
        pausable = share >= float(t["failed_job_pause_share"]) and j.get("has_schedule") and not j.get("schedule_paused")
        out.append(_rec("FAILED_JOB_SPEND",
                        title=f"Job '{j.get('job_name')}' failed {failed} of {runs} runs (30 d)",
                        evidence=ev, savings=failed_cost,
                        basis=(f"estimate: billed cost of the {failed} runs whose result was not SUCCEEDED in 30 d "
                               f"({_money(failed_cost)}; system.lakeflow.job_run_timeline ⋈ system.billing by job_run_id) — "
                               "recoverable if the failure is fixed or the schedule paused"),
                        action_type="job_pause_schedule" if pausable else "submit_for_review",
                        action_params={"job_id": str(j["job_id"])} if pausable else
                        {"note": f"{failed}/{runs} runs failed in 30 d — fix or pause"},
                        floor="medium" if share >= float(t["failed_job_pause_share"]) else "low", **common))
    ap_cost = model.safe_float(j.get("all_purpose_cost"), 0.0)
    ratio = model.safe_float(j.get("jobs_to_all_purpose_price_ratio"))
    if ap_cost >= float(t["all_purpose_job_min_cost"]):
        sav = None if ratio is None else ap_cost * (1.0 - ratio)
        out.append(_rec("ALL_PURPOSE_FOR_JOBS",
                        title=f"Job '{j.get('job_name')}' runs on all-purpose compute",
                        evidence={**ev, "all_purpose_cost_30d": round(ap_cost, 2),
                                  "all_purpose_task_hours_30d": j.get("all_purpose_hours"),
                                  "jobs_to_all_purpose_price_ratio": ratio},
                        savings=sav,
                        basis=(f"estimate: {_money(ap_cost)} all-purpose cost attributed to this job's task hours (30 d) × "
                               f"(1 − jobs/all-purpose list price ratio {ratio:.2f})") if ratio is not None else
                        "not quantified — no jobs-compute list price for the all-purpose SKU",
                        action_type="submit_for_review",
                        action_params={"note": "move the job's tasks to job compute or serverless"}, **common))
    return out


# ───────────────────────────────────────────────────────────────── serving ──
def serving_recs(e: dict, t: dict) -> list[dict]:
    if e.get("is_pay_per_token"):
        return []
    billed7 = model.safe_float(e.get("billed_7d"), 0.0)
    if billed7 < float(t["serving_idle_min_cost_7d"]):
        return []
    requests = e.get("requests_7d")
    stz = e.get("scale_to_zero")
    hours = int(e.get("billed_hours_7d") or 0)
    common = dict(resource_type="SERVING_ENDPOINT", resource_id=e["endpoint_name"], resource_name=e["endpoint_name"],
                  workspace_id=e.get("workspace_id"), owner=e.get("creator"), is_sandbox=e.get("is_sandbox"))
    ev = {"billed_7d": round(billed7, 2), "billed_30d": e.get("billed_30d"), "requests_7d": requests,
          "usage_tracking": e.get("usage_tracking"), "scale_to_zero": stz, "workload_size": e.get("workload_size"),
          "workload_type": e.get("workload_type"), "billed_hours_7d": hours}
    action = ("serving_scale_to_zero", {"endpoint_name": e["endpoint_name"]}) if stz is False else \
        ("submit_for_review", {"note": "provisioned endpoint with no traffic — scale to zero or delete"})
    if requests is not None and int(requests) == 0:
        sav = billed7 * MONTH_FACTOR_7D
        return [_rec("IDLE_SERVING_ENDPOINT", title=f"Serving endpoint '{e['endpoint_name']}' billed with zero requests (7 d)",
                     evidence=ev, savings=sav,
                     basis=(f"estimate: 7-day billed {_money(billed7)} with 0 requests (system.serving.endpoint_usage) × 30/7 — "
                            "all of it is idle provisioned capacity"),
                     action_type=action[0], action_params=action[1], **common)]
    if requests is None and stz is False and hours >= float(t["serving_always_on_hour_share"]) * 168:
        return [_rec("IDLE_SERVING_ENDPOINT",
                     title=f"Serving endpoint '{e['endpoint_name']}' is always on without scale-to-zero (traffic not measured)",
                     evidence={**ev, "upper_bound_monthly": round(billed7 * MONTH_FACTOR_7D, 2)}, savings=None,
                     basis=(f"not quantified — request volume is not measured (AI Gateway usage tracking off); billed in "
                            f"{hours} of 168 h. Upper bound if idle: {_money(billed7 * MONTH_FACTOR_7D)}/month"),
                     action_type=action[0], action_params=action[1], floor="medium", **common)]
    return []


# ───────────────────────────────────────────────────────────────── tagging ──
def untagged_recs(u: dict, t: dict) -> list[dict]:
    total, untagged = model.safe_float(u.get("total_30d"), 0.0), model.safe_float(u.get("untagged_30d"), 0.0)
    if total <= 0 or untagged < float(t["untagged_min_cost_30d"]) or untagged / total < float(t["untagged_min_share"]):
        return []
    share = untagged / total
    return [_rec("UNTAGGED_SPEND", resource_type="WORKSPACE", resource_id=str(u["workspace_id"]),
                 resource_name=u.get("workspace_name"), workspace_id=str(u["workspace_id"]), owner=None,
                 title=f"{share * 100:.0f} % of 30-day billed spend carries no chargeback tag",
                 evidence={"total_billed_30d": round(total, 2), "untagged_billed_30d": round(untagged, 2),
                           "untagged_share": round(share, 4), "tag_keys": u.get("tag_keys"),
                           "top_untagged_resources": u.get("top") or []},
                 savings=None,
                 basis=(f"not a saving — allocation gap: {_money(untagged)} ({share * 100:.1f} %) of 30-day billed spend has "
                        "none of the chargeback tags (business_unit, department, team, environment, project, cost_center) "
                        "and cannot be charged back"),
                 action_type="submit_for_review", action_params={"note": "tag the top untagged resources"},
                 is_sandbox=False, floor="medium" if share >= 0.5 else "low")]
