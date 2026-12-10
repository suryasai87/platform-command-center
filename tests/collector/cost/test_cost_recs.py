import datetime as dt
import os
import re

import pytest

from collector.cost import recs

T = recs.thresholds()
H0 = dt.datetime(2026, 12, 1, 0, 0)
ACTIONS_MD = os.path.join(os.path.dirname(__file__), "..", "..", "..", "contracts", "actions.md")


def hours(cpus, start=H0, frac=None):
    return [(start + dt.timedelta(hours=i), c) if frac is None else (start + dt.timedelta(hours=i), c, frac)
            for i, c in enumerate(cpus)]


def catalogue():
    """action_type → allowed param names, parsed from contracts/actions.md."""
    out = {}
    for line in open(ACTIONS_MD, encoding="utf-8"):
        m = re.match(r"^\| `([a-z_]+)` \| [a-z]+ \| ([^|]*) \|", line)
        if not m:
            continue
        raw = re.sub(r"\([^)]*\)", "", m.group(2))
        out[m.group(1)] = {p.strip().rstrip("[]").strip() for p in re.split(r"[,/]", raw) if p.strip()}
    return out


def assert_actionable(rec):
    cat = catalogue()
    assert rec["action_type"] in cat, rec["action_type"]
    extra = set(rec["action_params"] or {}) - cat[rec["action_type"]]
    assert not extra, f"{rec['rec_type']}: params {extra} not in actions.md for {rec['action_type']}"
    assert rec["savings_basis"]
    assert rec["rec_id"] == recs.rec_id(rec["rec_type"], rec["workspace_id"], rec["resource_type"], rec["resource_id"])


def cluster(**kw):
    base = {"cluster_id": "0101-abc", "cluster_name": "dev", "workspace_id": "1", "owner": "o@corp.example",
            "state": "RUNNING", "cluster_source": "UI", "autotermination_minutes": 0, "node_type": "m5.xlarge",
            "num_workers": 0, "dbr_version": "17.3.x-scala2.13", "running_hours_7d": 168.0, "avg_cpu_pct": 2.0,
            "p95_cpu_pct": 3.0, "billed_7d": 168.0, "billed_30d": 720.0, "hourly": hours([1.0] * 168),
            "is_sandbox": False}
    base.update(kw)
    return base


# ───────────────────────────────────────────────────────────── stretches ──
def test_idle_stretches_break_on_busy_hours_and_gaps():
    h = hours([1, 1, 50, 1, 1, 1]) + [(H0 + dt.timedelta(hours=10), 1.0)]  # gap 6..9 → new stretch
    assert recs.idle_stretches(h, 5.0) == [2.0, 3.0, 1.0]
    assert recs.idle_stretches(hours([1, 1], frac=0.5), 5.0) == [1.0]
    assert recs.recoverable_hours([2.0, 3.0, 1.0], keep_hours=1.0) == pytest.approx(3.0)
    assert recs.recoverable_hours([10.0], keep_hours=1.0, cap_hours=4.0) == pytest.approx(3.0)


# ───────────────────────────────────────────────────────────── clusters ──
def test_no_autotermination_positive_and_savings_math():
    out = recs.cluster_recs(cluster(), T)
    r = next(x for x in out if x["rec_type"] == "NO_AUTOTERMINATION")
    # one idle stretch of 168 h, 60-min autotermination would cut 167 h; $1/h; × 30/7
    assert r["est_monthly_savings"] == pytest.approx(167 * 1.0 * 30 / 7, abs=0.01)
    assert r["severity"] == "high" and r["action_type"] == "cluster_set_autotermination"
    assert r["action_params"] == {"cluster_id": "0101-abc", "minutes": 60}
    assert "estimate" in r["savings_basis"]
    assert not any(x["rec_type"] == "IDLE_CLUSTER" for x in out)  # time-based rules are exclusive
    assert_actionable(r)


def test_no_autotermination_negative_and_job_clusters_skipped():
    assert not [x for x in recs.cluster_recs(cluster(autotermination_minutes=30, hourly=hours([90.0] * 10)), T)
                if x["rec_type"] == "NO_AUTOTERMINATION"]
    assert recs.cluster_recs(cluster(cluster_source="JOB"), T) == []


def test_no_autotermination_without_telemetry_is_not_quantified():
    r = recs.cluster_recs(cluster(hourly=[], running_hours_7d=None, billed_7d=None), T)[0]
    assert r["rec_type"] == "NO_AUTOTERMINATION" and r["est_monthly_savings"] is None
    assert r["savings_basis"].startswith("not quantified")


def test_long_autotermination_positive_negative():
    c = cluster(autotermination_minutes=240, hourly=hours([1.0] * 3 + [80.0] + [1.0] * 10), running_hours_7d=14.0,
                billed_7d=28.0)
    r = next(x for x in recs.cluster_recs(c, T) if x["rec_type"] == "LONG_AUTOTERMINATION")
    # stretches 3 h and 10 h; capped at 4 h; minus the 1 h a 60-min autotermination keeps → 2 + 3 = 5 h; $2/h
    assert r["est_monthly_savings"] == pytest.approx(5 * 2.0 * 30 / 7, abs=0.01)
    assert_actionable(r)
    assert not [x for x in recs.cluster_recs(cluster(autotermination_minutes=120), T) if x["rec_type"] == "LONG_AUTOTERMINATION"]


def test_idle_cluster_positive_negative():
    c = cluster(autotermination_minutes=30, hourly=hours([1.0] * 20), running_hours_7d=20.0, billed_7d=40.0)
    r = next(x for x in recs.cluster_recs(c, T) if x["rec_type"] == "IDLE_CLUSTER")
    assert r["est_monthly_savings"] == pytest.approx(19.0 * 2.0 * 30 / 7, abs=0.01)  # 20 h stretch − max(30 min, 1 h)
    assert r["action_type"] == "cluster_terminate" and r["action_params"] == {"cluster_id": "0101-abc"}
    assert_actionable(r)
    stopped = next(x for x in recs.cluster_recs({**c, "state": "TERMINATED"}, T) if x["rec_type"] == "IDLE_CLUSTER")
    assert stopped["action_type"] == "submit_for_review" and stopped["action_params"]["subject"] == stopped["rec_id"]
    busy = cluster(autotermination_minutes=30, hourly=hours([1.0, 60.0] * 10), running_hours_7d=20.0, billed_7d=40.0)
    assert not [x for x in recs.cluster_recs(busy, T) if x["rec_type"] == "IDLE_CLUSTER"]


def test_underutilized_cluster_positive_negative():
    c = cluster(autotermination_minutes=60, num_workers=8, avg_cpu_pct=10.0, p95_cpu_pct=15.0, running_hours_7d=50.0,
                hourly=hours([30.0] * 50), billed_30d=900.0)
    r = next(x for x in recs.cluster_recs(c, T) if x["rec_type"] == "UNDERUTILIZED_CLUSTER")
    new = 2  # ceil(8 × 15 / 60)
    assert r["action_params"] == {"cluster_id": "0101-abc", "num_workers": new}
    assert r["est_monthly_savings"] == pytest.approx(900.0 * 8 / 9 * (1 - new / 8), abs=0.01)
    assert_actionable(r)
    assert not [x for x in recs.cluster_recs({**c, "p95_cpu_pct": 55.0}, T) if x["rec_type"] == "UNDERUTILIZED_CLUSTER"]
    assert not [x for x in recs.cluster_recs({**c, "num_workers": 1}, T) if x["rec_type"] == "UNDERUTILIZED_CLUSTER"]


def test_old_runtime_positive_negative():
    r = next(x for x in recs.cluster_recs(cluster(dbr_version="12.2.x-scala2.12"), T) if x["rec_type"] == "OLD_RUNTIME")
    assert r["est_monthly_savings"] is None and r["severity"] == "medium" and r["savings_basis"].startswith("not quantified")
    assert_actionable(r)
    assert not [x for x in recs.cluster_recs(cluster(), T) if x["rec_type"] == "OLD_RUNTIME"]
    idle_old = cluster(dbr_version="11.3.x", state="TERMINATED", billed_30d=0.0)
    assert not [x for x in recs.cluster_recs(idle_old, T) if x["rec_type"] == "OLD_RUNTIME"]


# ───────────────────────────────────────────────────────────── warehouses ──
def wh(**kw):
    base = {"warehouse_id": "w1", "name": "bi", "workspace_id": "1", "owner": "o@corp.example", "size": "Small",
            "auto_stop_mins": 10, "state": "STOPPED", "is_serverless": True, "running_hours_7d": 10.0,
            "idle_running_hours_7d": 1.0, "sessions_7d": 6, "query_count_7d": 500, "p95_exec_ms": 20000,
            "queued_queries_7d": 3, "spill_queries_7d": 0, "billed_30d": 700.0, "dbu_30d": 1000.0,
            "list_price_per_dbu": 0.7, "is_sandbox": False}
    base.update(kw)
    return base


def test_idle_warehouse_positive_and_math():
    w = wh(running_hours_7d=40.0, idle_running_hours_7d=30.0, sessions_7d=6, state="RUNNING")
    r = next(x for x in recs.warehouse_recs(w, T) if x["rec_type"] == "IDLE_WAREHOUSE")
    recoverable = 30.0 - 6 * 10 / 60
    assert r["est_monthly_savings"] == pytest.approx(recoverable * 30 / 7 * 12 * 0.7, abs=0.01)
    assert r["action_type"] == "warehouse_stop"
    assert_actionable(r)
    assert not [x for x in recs.warehouse_recs(w, T) if x["rec_type"] == "WAREHOUSE_AUTOSTOP_HIGH"]


def test_idle_warehouse_negative():
    assert not [x for x in recs.warehouse_recs(wh(running_hours_7d=40.0, idle_running_hours_7d=10.0), T)
                if x["rec_type"] == "IDLE_WAREHOUSE"]
    assert not [x for x in recs.warehouse_recs(wh(running_hours_7d=2.0, idle_running_hours_7d=2.0), T)
                if x["rec_type"] == "IDLE_WAREHOUSE"]


def test_autostop_high_positive_math_and_sandbox_with_no_sessions():
    r = next(x for x in recs.warehouse_recs(wh(auto_stop_mins=30, sessions_7d=14), T) if x["rec_type"] == "WAREHOUSE_AUTOSTOP_HIGH")
    assert r["est_monthly_savings"] == pytest.approx(14 * 25 / 60 * 30 / 7 * 12 * 0.7, abs=0.01)
    assert r["action_params"] == {"warehouse_id": "w1", "auto_stop_mins": 5}
    assert_actionable(r)
    sbx = next(x for x in recs.warehouse_recs(wh(size="2X-Small", auto_stop_mins=30, sessions_7d=0, running_hours_7d=0,
                                                 idle_running_hours_7d=0, billed_30d=0, dbu_30d=0, is_sandbox=True), T)
               if x["rec_type"] == "WAREHOUSE_AUTOSTOP_HIGH")
    assert sbx["est_monthly_savings"] == 0.0 and sbx["is_sandbox"] is True and "no sessions" in sbx["savings_basis"]


def test_autostop_high_negative_and_classic_threshold():
    assert not [x for x in recs.warehouse_recs(wh(auto_stop_mins=10), T) if x["rec_type"] == "WAREHOUSE_AUTOSTOP_HIGH"]
    assert not [x for x in recs.warehouse_recs(wh(auto_stop_mins=20, is_serverless=False), T)
                if x["rec_type"] == "WAREHOUSE_AUTOSTOP_HIGH"]
    never = next(x for x in recs.warehouse_recs(wh(auto_stop_mins=0, is_serverless=False), T)
                 if x["rec_type"] == "WAREHOUSE_AUTOSTOP_HIGH")
    assert "never auto-stops" in never["title"] and never["action_params"]["auto_stop_mins"] == 10


def test_oversized_warehouse_positive_negative():
    w = wh(size="Medium", p95_exec_ms=1200, queued_queries_7d=0, spill_queries_7d=0, query_count_7d=400)
    r = next(x for x in recs.warehouse_recs(w, T) if x["rec_type"] == "OVERSIZED_WAREHOUSE")
    assert r["action_params"] == {"warehouse_id": "w1", "cluster_size": "Small"}
    assert r["est_monthly_savings"] == pytest.approx(700.0 * (1 - 12 / 24) * 0.5, abs=0.01)
    assert_actionable(r)
    assert not [x for x in recs.warehouse_recs({**w, "queued_queries_7d": 2}, T) if x["rec_type"] == "OVERSIZED_WAREHOUSE"]
    assert not [x for x in recs.warehouse_recs({**w, "size": "X-Small"}, T) if x["rec_type"] == "OVERSIZED_WAREHOUSE"]
    assert not [x for x in recs.warehouse_recs({**w, "query_count_7d": 10}, T) if x["rec_type"] == "OVERSIZED_WAREHOUSE"]


def test_warehouse_rate_prefers_realised_billed_rate():
    assert recs.warehouse_rate(wh())[0] == pytest.approx(0.7)
    assert recs.warehouse_rate(wh(billed_30d=0, dbu_30d=0, list_price_per_dbu=0.95)) == (0.95, "list $/DBU of its SKU")


# ───────────────────────────────────────────────────────────── jobs ──
def job(**kw):
    base = {"job_id": "42", "job_name": "nightly", "workspace_id": "1", "run_as": "o@corp.example", "creator": None,
            "runs": 100, "failed_runs": 100, "billed_cost": 50.0, "failed_run_cost": 50.0, "compute_kind": "serverless",
            "has_schedule": True, "schedule_paused": False, "is_sandbox": False}
    base.update(kw)
    return base


def test_failed_job_spend_pause_when_always_failing():
    r = recs.job_recs(job(), T)[0]
    assert r["rec_type"] == "FAILED_JOB_SPEND" and r["est_monthly_savings"] == 50.0
    assert r["action_type"] == "job_pause_schedule" and r["action_params"] == {"job_id": "42"}
    assert r["severity"] == "medium"
    assert_actionable(r)


def test_failed_job_spend_review_when_intermittent_and_negative_below_floor():
    r = recs.job_recs(job(failed_runs=10, failed_run_cost=20.0), T)[0]
    assert r["action_type"] == "submit_for_review" and r["severity"] == "low"
    assert_actionable(r)
    assert recs.job_recs(job(failed_run_cost=4.99), T) == []
    assert recs.job_recs(job(failed_runs=0, failed_run_cost=0.0), T) == []


def test_all_purpose_for_jobs_positive_negative():
    r = next(x for x in recs.job_recs(job(failed_runs=0, failed_run_cost=0, all_purpose_cost=100.0,
                                          jobs_to_all_purpose_price_ratio=0.3), T) if x["rec_type"] == "ALL_PURPOSE_FOR_JOBS")
    assert r["est_monthly_savings"] == pytest.approx(70.0)
    assert_actionable(r)
    assert recs.job_recs(job(failed_runs=0, failed_run_cost=0, all_purpose_cost=2.0, jobs_to_all_purpose_price_ratio=0.3), T) == []


# ───────────────────────────────────────────────────────────── serving ──
def ep(**kw):
    base = {"endpoint_name": "agent-x", "workspace_id": "1", "creator": "o@corp.example", "is_pay_per_token": False,
            "billed_7d": 46.0, "billed_30d": 190.0, "requests_7d": 0, "usage_tracking": True, "scale_to_zero": False,
            "workload_size": "Small", "workload_type": "CPU", "billed_hours_7d": 168, "is_sandbox": False}
    base.update(kw)
    return base


def test_idle_serving_measured_zero_requests():
    r = recs.serving_recs(ep(), T)[0]
    assert r["est_monthly_savings"] == pytest.approx(46.0 * 30 / 7, abs=0.01)
    assert r["action_type"] == "serving_scale_to_zero" and r["action_params"] == {"endpoint_name": "agent-x"}
    assert_actionable(r)


def test_idle_serving_unmeasured_always_on_is_not_quantified():
    r = recs.serving_recs(ep(requests_7d=None, usage_tracking=False), T)[0]
    assert r["est_monthly_savings"] is None and "not measured" in r["savings_basis"]
    assert r["evidence"]["upper_bound_monthly"] == pytest.approx(197.14, abs=0.01)


def test_idle_serving_negatives():
    assert recs.serving_recs(ep(requests_7d=12), T) == []
    assert recs.serving_recs(ep(is_pay_per_token=True), T) == []
    assert recs.serving_recs(ep(billed_7d=0.5), T) == []
    assert recs.serving_recs(ep(requests_7d=None, billed_hours_7d=40), T) == []


# ───────────────────────────────────────────────────────────── tagging / misc ──
def test_untagged_spend_positive_negative():
    u = {"workspace_id": "1", "workspace_name": "ws", "total_30d": 1000.0, "untagged_30d": 800.0,
         "top": [{"resource_id": "a", "untagged_billed_30d": 500.0}]}
    r = recs.untagged_recs(u, T)[0]
    assert r["est_monthly_savings"] is None and r["severity"] == "medium" and "allocation gap" in r["savings_basis"]
    assert_actionable(r)
    assert recs.untagged_recs({**u, "untagged_30d": 100.0}, T) == []      # 10 % share
    assert recs.untagged_recs({**u, "total_30d": 90.0, "untagged_30d": 90.0}, T) == []  # under $100


def test_severity_and_stable_ids():
    assert recs.severity_for(None) == "low"
    assert recs.severity_for(99.99) == "low" and recs.severity_for(100) == "medium" and recs.severity_for(500) == "high"
    assert recs.severity_for(10, floor="medium") == "medium"
    a = recs.rec_id("IDLE_WAREHOUSE", "1", "SQL_WAREHOUSE", "w1")
    assert a == recs.rec_id("IDLE_WAREHOUSE", "1", "SQL_WAREHOUSE", "w1") and len(a) == 40
    assert a != recs.rec_id("IDLE_WAREHOUSE", "2", "SQL_WAREHOUSE", "w1")


def test_thresholds_override_types():
    t = recs.thresholds({"autostop_high_mins_serverless": "20", "unknown": 1, "oversized_min_size": "Medium"})
    assert t["autostop_high_mins_serverless"] == 20 and "unknown" not in t and t["oversized_min_size"] == "Medium"


def test_catalogue_parser_sees_cost_actions():
    cat = catalogue()
    assert cat["warehouse_set_autostop"] == {"warehouse_id", "auto_stop_mins"}
    assert cat["cluster_resize"] == {"cluster_id", "num_workers", "autoscale"}
    assert cat["submit_for_review"] == {"subject", "note"}


# ───────────────────────────────────────────────────────────── warehouse measurement / simulation ──
def test_autostop_simulation_merges_sessions():
    t0 = dt.datetime(2026, 12, 1, 9, 0)
    q = [(t0, t0 + dt.timedelta(minutes=1)),                            # session A
         (t0 + dt.timedelta(minutes=8), t0 + dt.timedelta(minutes=9)),  # 7 min later
         (t0 + dt.timedelta(hours=2), None)]                            # session B (running query, end unknown)
    # 20-min auto-stop: A = 9:00 → 9:29, B = 11:00 → 11:20 → 29 + 20 min
    assert recs.autostop_running_hours(q, 20) == pytest.approx(49 / 60)
    # 5-min auto-stop: A splits (9:00–9:06, 9:08–9:14), B 11:00–11:05 → 6 + 6 + 5 min
    assert recs.autostop_running_hours(q, 5) == pytest.approx(17 / 60)
    assert recs.autostop_running_hours([], 10) == 0.0


def test_autostop_uses_simulation_measured_cost_and_cap():
    w = wh(auto_stop_mins=20, sessions_7d=41, billed_7d=70.0, running_hours_7d=25.0,
           sim_hours_current=25.0, sim_hours_recommended=16.0)
    r = next(x for x in recs.warehouse_recs(w, T) if x["rec_type"] == "WAREHOUSE_AUTOSTOP_HIGH")
    assert r["est_monthly_savings"] == pytest.approx(9.0 * 30 / 7 * (70.0 / 25.0), abs=0.01)
    assert "replaying" in r["savings_basis"] and "measured" in r["savings_basis"]
    huge = next(x for x in recs.warehouse_recs({**w, "sim_hours_current": 500.0, "sim_hours_recommended": 0.0}, T)
                if x["rec_type"] == "WAREHOUSE_AUTOSTOP_HIGH")
    assert huge["est_monthly_savings"] == pytest.approx(70.0 * 30 / 7, abs=0.01)  # capped at what it costs


def test_unbilled_warehouse_uses_workspace_sku_price_and_zero_without_sessions():
    w = wh(auto_stop_mins=30, sessions_7d=0, billed_30d=0, dbu_30d=0, billed_7d=None, running_hours_7d=0,
           list_price_per_dbu=None, fallback_list_price_per_dbu=0.70, size="2X-Small")
    r = next(x for x in recs.warehouse_recs(w, T) if x["rec_type"] == "WAREHOUSE_AUTOSTOP_HIGH")
    assert r["est_monthly_savings"] == 0.0 and "no sessions" in r["savings_basis"]
    assert recs.warehouse_rate(w) == (0.70, "list $/DBU of the workspace's SQL SKU (not billed yet)")
    assert recs.warehouse_hourly_cost(w)[0] == pytest.approx(4 * 0.70)


def test_oversized_skipped_when_time_rule_already_takes_the_spend():
    w = wh(size="Small", auto_stop_mins=20, sessions_7d=9, p95_exec_ms=900, queued_queries_7d=0, spill_queries_7d=0,
           query_count_7d=94, billed_30d=50.0, billed_7d=19.0, running_hours_7d=4.5,
           sim_hours_current=4.5, sim_hours_recommended=0.5)
    types = [x["rec_type"] for x in recs.warehouse_recs(w, T)]
    assert "WAREHOUSE_AUTOSTOP_HIGH" in types and "OVERSIZED_WAREHOUSE" not in types


def test_idle_cpu_threshold_treats_idle_spark_driver_as_idle():
    c = cluster(hourly=hours([5.5] * 48 + [6.9] * 48), running_hours_7d=96.0, billed_7d=129.6)
    r = next(x for x in recs.cluster_recs(c, T) if x["rec_type"] == "NO_AUTOTERMINATION")
    assert r["evidence"]["idle_hours_7d"] == 96.0
    assert r["est_monthly_savings"] == pytest.approx(95 * 1.35 * 30 / 7, abs=0.01)
