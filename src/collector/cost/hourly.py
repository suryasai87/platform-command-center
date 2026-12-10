"""cost_hourly — last 72 h of spend, hour × workspace × billing_origin_product (billed + list).

Runs every 30 min in the audit job (must finish in < 3 min): one aggregate over system.billing.cost (no usage join),
overwritten atomically. usage_hour = date_trunc('hour', usage_start_time) in UTC; billed = effective_cost.
"""
import os
import sys

_d = os.path.dirname(os.path.abspath(sys.argv[0])) if sys.argv and sys.argv[0] else os.getcwd()
_ROOT = next((sys.argv[i + 1] for i, a in enumerate(sys.argv[:-1]) if a == "--root"), None)
if _ROOT:
    sys.path.insert(0, os.path.join(_ROOT, "src"))
else:
    while _d != os.path.dirname(_d) and not os.path.isdir(os.path.join(_d, "collector", "common")):
        _d = os.path.dirname(_d)
    sys.path.insert(0, _d)

import datetime as dt  # noqa: E402

from collector.common import spark_io  # noqa: E402
from collector.common.args import parse_args  # noqa: E402
from collector.cost import helpers as H  # noqa: E402

TASK = "cost_hourly"


def _extra(p):
    p.add_argument("--hours", type=int, default=72, help="window (hours back from the run start)")


def run(spark, args, snap):
    now = spark_io.snapshot_ts(snap).replace(tzinfo=None)
    start = (now - dt.timedelta(hours=args.hours)).replace(minute=0, second=0, microsecond=0)
    ws_in = H.in_list(spark_io.workspace_ids(args))
    df = spark.sql(f"""
SELECT date_trunc('hour', usage_start_time) AS usage_hour, workspace_id, billing_origin_product,
       round(sum(CAST(effective_cost AS DOUBLE)), 6) AS billed_cost, round(sum(CAST(list_cost AS DOUBLE)), 6) AS list_cost
FROM system.billing.cost
WHERE workspace_id IN ({ws_in}) AND usage_start_time >= {H.ts_lit(start)}
GROUP BY 1, 2, 3""")
    n = spark_io.write_gold(spark, df, args, "cost_hourly", snapshot_id=snap, cluster_by=["usage_hour"])
    latest = spark.sql(f"SELECT max(usage_hour) AS h FROM {spark_io.fq(args, 'cost_hourly')}").collect()[0]["h"]
    H.log(f"cost_hourly rows={n} window_start={start} latest_hour={latest}")
    return {"cost_hourly": n, "window_start": str(start), "latest_hour": str(latest)}


def main():
    args = parse_args(_extra)
    spark_io.run_task("audit", TASK, run, args)


# serverless spark_python_task executes the file with __file__ = None (and __name__ may not be "__main__")
if __name__ == "__main__" or globals().get("__file__") is None:
    main()
