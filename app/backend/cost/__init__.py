"""Cost intelligence (backend-cost track): overview, explorer, budgets, optimisation, chargeback, labour, mappings.

Every number carries its basis (``basis.py``): billed · list · estimate (with method) · allocated (with rule).
Reads go through ``core.reader`` (Lakebase ``pcc_serving`` → warehouse gold → synthetic fixture); app state lives in
the ``pcc`` schema (budget, cost_mapping, rate_card, rec_state, export_log). ``alerts.cost_alert_candidates()`` feeds
the alerts poller.
"""

# objects created by migrations 3NN that /api/health checks (core.migrations.self_check)
REQUIRED = ["budget_name_active_uq"]
