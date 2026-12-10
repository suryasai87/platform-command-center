"""Small Spark / REST helpers shared by the cost entry scripts (kept out of the pure modules)."""
from __future__ import annotations

import datetime as dt
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Iterable, Optional


def in_list(values: Iterable[str]) -> str:
    vals = ["'" + str(v).replace("\\", "\\\\").replace("'", "\\'") + "'" for v in values]
    if not vals:
        raise ValueError("empty IN list")
    return ", ".join(vals)


def ts_lit(t: dt.datetime) -> str:
    if t.tzinfo is not None:
        t = t.astimezone(dt.timezone.utc).replace(tzinfo=None)
    return f"TIMESTAMP'{t.strftime('%Y-%m-%d %H:%M:%S')}'"


def date_lit(d: dt.date) -> str:
    return f"DATE'{d.isoformat()}'"


def log(msg: str) -> None:
    print(f"[cost {dt.datetime.now(dt.timezone.utc).strftime('%H:%M:%S')}] {msg}", flush=True)


def timed(label: str):
    """Context manager printing the elapsed seconds of a step."""
    class _T:
        def __enter__(self):
            self.t0 = time.time()
            return self

        def __exit__(self, *exc):
            log(f"{label}: {time.time() - self.t0:.1f}s" + (" (failed)" if exc[0] else ""))
            return False
    return _T()


def workspace_client():
    from databricks.sdk import WorkspaceClient

    return WorkspaceClient()


def api_get(w, path: str, query: Optional[dict] = None, retries: int = 3) -> dict:
    delay = 1.0
    for attempt in range(retries):
        try:
            return w.api_client.do("GET", path, query=query or None) or {}
        except Exception as e:  # noqa: BLE001
            msg = str(e)
            if attempt + 1 < retries and any(s in msg for s in ("429", "503", "TEMPORARILY", "Timeout", "timed out")):
                time.sleep(delay)
                delay *= 2
                continue
            raise


def api_list(w, path: str, key: str, query: Optional[dict] = None, *, page_param: str = "page_token",
             token_field: str = "next_page_token", max_pages: int = 500) -> list[dict]:
    out: list[dict] = []
    q = dict(query or {})
    for _ in range(max_pages):
        resp = api_get(w, path, q)
        out.extend(resp.get(key) or [])
        tok = resp.get(token_field)
        if not tok:
            break
        q[page_param] = tok
    return out


def parallel_map(fn: Callable[[Any], Any], items: list, workers: int = 8) -> list:
    """fn over items in a thread pool; an item whose call raises maps to None (logged)."""
    def safe(x):
        try:
            return fn(x)
        except Exception as e:  # noqa: BLE001
            print(f"[cost] WARN {getattr(fn, '__name__', 'call')}({str(x)[:80]}) failed: {str(e)[:200]}", file=sys.stderr)
            return None
    if not items:
        return []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(safe, items))


def table_exists(spark, full_name: str) -> bool:
    from collector.common import spark_io

    return spark_io.table_exists(spark, full_name)


def sandbox_keys(spark, args) -> set[str]:
    """resource_key set of the sandbox ownership ledger (empty when setup has not written it yet)."""
    from collector.common import spark_io

    t = spark_io.fq(args, "sandbox_resources")
    if not spark_io.table_exists(spark, t):
        log("sandbox_resources not found — no object is flagged is_sandbox")
        return set()
    return {r["resource_key"] for r in spark.sql(f"SELECT resource_key FROM {t}").collect() if r["resource_key"]}


def ms_to_ts(ms) -> Optional[dt.datetime]:
    if ms in (None, "", 0):
        return None
    try:
        return dt.datetime.fromtimestamp(int(ms) / 1000.0, tz=dt.timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def iso_to_ts(s) -> Optional[dt.datetime]:
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def jdump(obj) -> Optional[str]:
    if obj is None:
        return None
    return json.dumps(obj, sort_keys=True, default=str)
