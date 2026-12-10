"""Runtime settings — every value comes from the environment the bundle injects (``resources/app.yml``).

Nothing workspace-specific is hard-coded: another workspace gets its own catalog, project, warehouse, jobs and
admins from its own deployment. Locally ``scripts/run_local.sh`` sets the same ``PCC_*`` variables.

| env                              | meaning                                                                        |
|----------------------------------|--------------------------------------------------------------------------------|
| PCC_APP_NAME                     | app name (titles, Where-it-runs links, job name prefix) — default ``platform-command-center`` |
| PCC_CATALOG                      | UC catalog holding the gold + sandbox schemas                                  |
| PCC_SCHEMA                       | UC schema of the gold (Delta) tables — default ``platform_cc``                 |
| PCC_SANDBOX_SCHEMA               | UC schema the app may change LIVE — default ``platform_cc_sandbox``            |
| PCC_SERVING_SCHEMA               | Lakebase schema the collector loads — default ``pcc_serving``                  |
| PCC_APP_SCHEMA                   | app-owned Lakebase schema — default ``pcc`` on Databricks Apps, ``pcc_dev`` locally (the app SP must create and own ``pcc``) |
| PCC_WAREHOUSE_ID                 | SQL warehouse of the warehouse tier (falls back to ``DATABRICKS_WAREHOUSE_ID``) |
| PCC_LAKEBASE_PROJECT             | Lakebase autoscale project — default = app name                                |
| PCC_LAKEBASE_BRANCH              | live branch id — default ``production``                                        |
| PCC_LAKEBASE_ENDPOINT            | endpoint id on that branch — default ``primary``                               |
| PCC_LAKEBASE_DATABASE            | Postgres database — default ``PGDATABASE`` or ``databricks_postgres``          |
| PCC_LAKEBASE_HOST                | optional pinned host for the live branch (skips the endpoint lookup)           |
| PCC_PLATFORM_ADMINS              | ``<deployer>,<extra bootstrap admins>`` — the first is the deployer; never revocable in-app |
| PCC_EXECUTION_MODE               | ``sandbox_live`` (live only on ledger objects) · ``dry_run`` (never mutate) — default ``sandbox_live`` |
| PCC_ALLOW_MUTATIONS              | ``false`` = kiosk mode: every write answers 503                                |
| PCC_SETUP_JOB_ID / PCC_COLLECT_JOB_ID / PCC_AUDIT_JOB_ID / PCC_EXECUTOR_JOB_ID | bundle job ids (Where it runs, triggers) |
| PCC_GENIE_SPACE_ID               | optional Genie space id (Ask Genie)                                            |
| PCC_ACTION_CONFIRM_KEY           | secret (app resource ``action-confirm-key``) — HMAC key of confirm tokens; never logged or returned |
| DATABRICKS_HOST                  | workspace host (injected on Apps) → deep links                                 |
| PCC_WORKSPACE_ID                 | workspace id — falls back to ``DATABRICKS_WORKSPACE_ID`` (injected on Apps)    |
| PCC_FORCE_TIER                   | ``lakebase`` · ``warehouse`` · ``synthetic`` — pin the read tier (dev/tests)    |
| PCC_PROFILE                      | CLI profile for local runs (ignored on Apps, where the SP is injected)          |
| PCC_LOCAL_USER                   | identity used locally when no ``X-Forwarded-Email`` header is present          |
| PCC_PORT                         | local port — default 8060 (Apps injects ``DATABRICKS_APP_PORT``, which always wins) |
| PCC_CACHE_TTL_S                  | read cache TTL in seconds — default 30                                         |
| PCC_SYNTHETIC_AS_OF              | anchor date of the synthetic estate — default ``2026-12-08``                   |
| PCC_LOG_LEVEL                    | log level — default INFO                                                       |
| PCC_SKIP_MIGRATIONS / PCC_WARMUP | test/dev switches (startup migrations, warm-up read)                           |

Databricks Apps rejects empty env values, so a bundle passes the sentinel ``none`` for "unset"; it reads as unset.
"""
from __future__ import annotations

import functools
import os
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

from backend import __version__

if TYPE_CHECKING:  # pragma: no cover
    from databricks.sdk import WorkspaceClient

TIER_NAMES = ("lakebase", "warehouse", "synthetic")
EXECUTION_MODES = ("sandbox_live", "dry_run")
ExecutionMode = Literal["sandbox_live", "dry_run"]


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    if value is None:
        return default
    value = value.strip()
    return default if value.lower() in ("", "none", "null") else value


def _flag(name: str, default: bool) -> bool:
    return _env(name, "true" if default else "false").lower() in ("1", "true", "yes", "on")


def _float(name: str, default: float) -> float:
    try:
        return float(_env(name, str(default)))
    except ValueError:
        return default


def parse_emails(raw: str) -> tuple[str, ...]:
    """``"A@example.com, b@example.org;a@example.com"`` → ``("a@example.com", "b@example.org")`` — lower-cased,
    de-duplicated, order kept (the first entry is the deployer)."""
    seen: list[str] = []
    for part in (raw or "").replace(";", ",").split(","):
        email = part.strip().strip('"').strip("'").lower()
        if email and "@" in email and email not in seen:
            seen.append(email)
    return tuple(seen)


def on_databricks_apps() -> bool:
    return bool(os.environ.get("DATABRICKS_APP_NAME") or os.environ.get("DATABRICKS_APP_PORT"))


@dataclass(frozen=True, kw_only=True)
class Settings:
    app_name: str
    catalog: str
    schema: str
    sandbox_schema: str
    serving_schema: str
    app_schema: str
    warehouse_id: str
    lakebase_project: str
    lakebase_branch: str
    lakebase_endpoint: str
    lakebase_database: str
    platform_admins: tuple[str, ...]          # deployer first, then optional bootstrap admins
    execution_mode: ExecutionMode
    allow_mutations: bool
    setup_job_id: str | None
    collect_job_id: str | None
    audit_job_id: str | None
    executor_job_id: str | None
    genie_space_id: str | None
    action_confirm_key: str | None = field(default=None, repr=False)   # secret — never log / return
    host: str = ""
    workspace_id: str | None = None
    force_tier: str | None = None
    profile: str | None = None
    local_user: str | None = None
    cache_ttl_s: float = 30.0
    synthetic_as_of: str = "2026-12-08"
    version: str = __version__
    on_databricks_apps: bool = False

    # ---- derived
    @property
    def deployer(self) -> str | None:
        return self.platform_admins[0] if self.platform_admins else None

    @property
    def kiosk(self) -> bool:
        """``PCC_ALLOW_MUTATIONS=false`` → every write answers 503."""
        return not self.allow_mutations

    @property
    def uc_schema(self) -> str:
        """Backticked ``catalog.schema`` of the gold tables (warehouse SQL)."""
        return f"`{self.catalog}`.`{self.schema}`"

    def uc_table(self, table: str) -> str:
        return f"`{self.catalog}`.`{self.schema}`.`{table}`"

    @property
    def sandbox_prefix(self) -> str:
        """``catalog.sandbox_schema`` — UC objects under it are the only live-remediation UC targets."""
        return f"{self.catalog}.{self.sandbox_schema}"

    @property
    def endpoint_path(self) -> str:
        return f"projects/{self.lakebase_project}/branches/{self.lakebase_branch}/endpoints/{self.lakebase_endpoint}"


def _host() -> str:
    host = _env("DATABRICKS_HOST").rstrip("/")
    if host and not host.startswith("http"):
        host = f"https://{host}"
    return host


def _load() -> Settings:
    app_name = _env("PCC_APP_NAME", "platform-command-center")
    apps = on_databricks_apps()
    force = _env("PCC_FORCE_TIER").lower() or None
    if force not in (None, *TIER_NAMES):
        force = None
    mode = _env("PCC_EXECUTION_MODE", "sandbox_live").lower()
    if mode not in EXECUTION_MODES:
        mode = "dry_run"          # an unknown value must never widen what the app may change
    return Settings(
        app_name=app_name,
        catalog=_env("PCC_CATALOG"),
        schema=_env("PCC_SCHEMA", "platform_cc"),
        sandbox_schema=_env("PCC_SANDBOX_SCHEMA", "platform_cc_sandbox"),
        serving_schema=_env("PCC_SERVING_SCHEMA", "pcc_serving"),
        app_schema=_env("PCC_APP_SCHEMA", "pcc" if apps else "pcc_dev"),
        warehouse_id=_env("PCC_WAREHOUSE_ID") or _env("DATABRICKS_WAREHOUSE_ID"),
        lakebase_project=_env("PCC_LAKEBASE_PROJECT", app_name),
        lakebase_branch=_env("PCC_LAKEBASE_BRANCH", "production"),
        lakebase_endpoint=_env("PCC_LAKEBASE_ENDPOINT", "primary"),
        lakebase_database=_env("PCC_LAKEBASE_DATABASE") or _env("PGDATABASE", "databricks_postgres"),
        platform_admins=parse_emails(_env("PCC_PLATFORM_ADMINS")),
        execution_mode=mode,  # type: ignore[arg-type]
        allow_mutations=_flag("PCC_ALLOW_MUTATIONS", True),
        setup_job_id=_env("PCC_SETUP_JOB_ID") or None,
        collect_job_id=_env("PCC_COLLECT_JOB_ID") or None,
        audit_job_id=_env("PCC_AUDIT_JOB_ID") or None,
        executor_job_id=_env("PCC_EXECUTOR_JOB_ID") or None,
        genie_space_id=_env("PCC_GENIE_SPACE_ID") or None,
        action_confirm_key=_env("PCC_ACTION_CONFIRM_KEY") or None,
        host=_host(),
        workspace_id=_env("PCC_WORKSPACE_ID") or _env("DATABRICKS_WORKSPACE_ID") or None,
        force_tier=force,
        profile=_env("PCC_PROFILE") or None,
        local_user=_env("PCC_LOCAL_USER").lower() or None,
        cache_ttl_s=max(0.0, _float("PCC_CACHE_TTL_S", 30.0)),
        synthetic_as_of=_env("PCC_SYNTHETIC_AS_OF", "2026-12-08"),
        on_databricks_apps=apps,
    )


@functools.lru_cache(maxsize=1)
def get_settings() -> Settings:
    """The frozen settings of this process (re-read with ``reset_settings()``)."""
    return _load()


def reset_settings() -> None:
    """Re-read the environment (tests, and after a local env change). Also drops the workspace client."""
    global _client
    get_settings.cache_clear()
    with _client_lock:
        _client = None


_client: "WorkspaceClient | None" = None
_client_lock = threading.Lock()


def workspace_client() -> "WorkspaceClient":
    """One WorkspaceClient per process.

    On Databricks Apps the runtime injects the app service principal (``DATABRICKS_CLIENT_ID`` /
    ``DATABRICKS_CLIENT_SECRET``) and the SDK default chain picks it up — a profile must NOT be used there.
    Locally ``PCC_PROFILE`` selects the CLI profile.
    """
    global _client
    with _client_lock:
        if _client is None:
            from databricks.sdk import WorkspaceClient

            profile = get_settings().profile
            if profile and not os.environ.get("DATABRICKS_CLIENT_ID"):
                _client = WorkspaceClient(profile=profile)
            else:
                _client = WorkspaceClient()
        return _client


def preload_sdk() -> None:
    """Import the Databricks SDK (and the service modules the core uses) on the calling thread.

    app.py calls this before it starts any background thread: concurrent FIRST imports of
    ``databricks.sdk.service.*`` from several threads (migrations, health probes, warehouse reads) can raise
    ``_DeadlockError`` from Python's per-module import locks. Never raises."""
    try:
        import databricks.sdk  # noqa: F401
        import databricks.sdk.service.sql  # noqa: F401
        from databricks.sdk import WorkspaceClient  # noqa: F401
    except Exception:  # noqa: BLE001 — the first real call reports the problem
        pass


def workspace_host() -> str:
    """``https://<workspace>`` (no trailing slash), or "" when it cannot be resolved. Never raises."""
    host = get_settings().host
    if not host:
        try:
            host = (workspace_client().config.host or "").rstrip("/")
        except Exception:  # noqa: BLE001 — link builders must never fail
            host = ""
    if host and not host.startswith("http"):
        host = f"https://{host}"
    return host
