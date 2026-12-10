"""Cost domain collector (owner: collector-cost track).

Entry scripts (serverless spark_python_task):
- collect.py   cost_daily, cost_by_query, job_cost, compute_inventory, utilization, workspaces, estate_summary,
               list_prices, labor_activity + cost coverage rows
- analyze.py   cost_anomalies, cost_forecast, optimization_recs (reads the gold tables collect.py wrote)
- hourly.py    cost_hourly (last 72 h; runs every 30 min in the audit job)

Pure logic (no Spark, unit-tested offline in tests/collector/cost/):
- model.py     resource / tag / identity resolution rules (also rendered to Spark SQL), warehouse sizes, prices
- anomaly.py   robust z-score anomaly detection + severity + top drivers
- forecast.py  day-of-week seasonal linear trend forecast with empirical p10/p90
- recs.py      optimisation recommendation rules + savings maths
- labor.py     admin/ops effort from audit events (15-minute buckets)
"""
