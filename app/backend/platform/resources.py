"""Where it runs — deep links to every resource this deployment runs on, built at request time from the injected
settings. Nothing is hard-coded, so another workspace gets its own links; opening one uses the viewer's own
permissions. A failed item is dropped; this never fails the page.

Item shape: ``{"group", "label", "url" | None, "detail"}``.
"""
from __future__ import annotations

import logging
from typing import Any, Callable

from backend.core.config import get_settings, workspace_host

log = logging.getLogger("pcc.resources")

GROUPS = ("Lakebase", "Unity Catalog", "Jobs", "Compute", "Genie")


def items() -> dict[str, Any]:
    s = get_settings()
    try:
        host = workspace_host()
    except Exception:  # noqa: BLE001
        host = ""
    link: Callable[[str], str | None] = (lambda p: f"{host}{p}") if host else (lambda p: None)
    out: list[dict] = []

    def add(group: str, label: str, detail: str | None, path: str | None = None) -> None:
        try:
            if detail:
                out.append({"group": group, "label": label, "url": link(path) if path else None, "detail": detail})
        except Exception:  # noqa: BLE001 — one bad item never fails the panel
            log.debug("resource item %s failed", label, exc_info=True)

    p = s.lakebase_project
    add("Lakebase", "Project", p, f"/lakebase/projects/{p}" if p else None)
    add("Lakebase", "Branch · endpoint", f"{s.lakebase_branch} · {s.lakebase_endpoint}" if p else None,
        f"/lakebase/projects/{p}/branches/{s.lakebase_branch}" if p else None)
    add("Lakebase", "Database", s.lakebase_database if p else None)
    add("Lakebase", "Serving schema (collector output, read-only)", s.serving_schema if p else None)
    add("Lakebase", "App schema (alerts, requests, approvals, audit chain)", s.app_schema if p else None)
    if s.catalog:
        add("Unity Catalog", "Catalog", s.catalog, f"/explore/data/{s.catalog}")
        add("Unity Catalog", "Gold schema (row-filtered history)", f"{s.catalog}.{s.schema}", f"/explore/data/{s.catalog}/{s.schema}")
        add("Unity Catalog", "Remediation sandbox (the only live target)", f"{s.catalog}.{s.sandbox_schema}",
            f"/explore/data/{s.catalog}/{s.sandbox_schema}")
    for key, label, jid in (("setup", "Setup job", s.setup_job_id), ("collect", "Collect job (reconciliation)", s.collect_job_id),
                            ("audit", "Audit job (near-real-time)", s.audit_job_id),
                            ("executor", "Executor job (break-glass)", s.executor_job_id)):
        add("Jobs", label, f"{s.app_name}-{key}" + ("" if jid else " (id not configured)"), f"/jobs/{jid}" if jid else None)
    add("Compute", "Databricks App", s.app_name, f"/apps/{s.app_name}")
    add("Compute", "SQL warehouse", s.warehouse_id or None, f"/sql/warehouses/{s.warehouse_id}" if s.warehouse_id else None)
    add("Genie", "Genie space (answers questions, never acts)", s.genie_space_id or "not configured",
        f"/genie/rooms/{s.genie_space_id}" if s.genie_space_id else None)
    return {"items": out, "groups": [g for g in GROUPS if any(i["group"] == g for i in out)],
            "workspace_host": host or None, "note": "Links open in a new tab and use your own permissions."}
