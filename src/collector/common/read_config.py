"""read_config — resolve the monitored workspaces for this run and publish them as a task value.

    --monitored-workspace-ids  comma list; "self" = the workspace this job runs in (job parameter)
    ∪ enabled rows of Lakebase `pcc.monitored_workspace` (created later by the app; skipped quietly when the table
      is missing or not readable yet)
    → dbutils.jobs.taskValues.set("monitored_workspace_ids", "<id>,<id>")   (downstream: --workspaces {{tasks.read_config.values.monitored_workspace_ids}})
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

from collector.common import lakebase  # noqa: E402
from collector.common.args import parse_args, split_list  # noqa: E402
from collector.common.spark_io import current_workspace_id, parse_workspace_list  # noqa: E402

TASK_VALUE_KEY = "monitored_workspace_ids"


def lakebase_workspaces(project: str) -> list[str]:
    """Enabled workspace ids from pcc.monitored_workspace, or [] when the table is missing / not readable."""
    try:
        conn = lakebase.connect(project, retries=3)
    except Exception as e:  # noqa: BLE001
        print(f"[read_config] WARN Lakebase not reachable ({e}); using the job parameter only")
        return []
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT to_regclass('pcc.monitored_workspace') IS NOT NULL")
            if not cur.fetchone()[0]:
                print("[read_config] pcc.monitored_workspace does not exist yet (the app creates it) — skipped")
                return []
            cur.execute("SELECT has_schema_privilege('pcc', 'USAGE') "
                        "AND has_table_privilege('pcc.monitored_workspace', 'SELECT')")
            if not cur.fetchone()[0]:
                print("[read_config] no SELECT on pcc.monitored_workspace yet (grant_app adds pcc_collector_reader) — skipped")
                return []
            cur.execute("SELECT workspace_id::text FROM pcc.monitored_workspace WHERE enabled ORDER BY added_at NULLS LAST")
            rows = [r[0].strip() for r in cur.fetchall() if r[0]]
            print(f"[read_config] pcc.monitored_workspace enabled: {rows}")
            return rows
    except Exception as e:  # noqa: BLE001
        print(f"[read_config] WARN reading pcc.monitored_workspace failed ({type(e).__name__}: {e}) — skipped")
        return []
    finally:
        conn.close()


def resolve(param: str, extra: list[str], self_id: str) -> list[str]:
    ids = parse_workspace_list(param or "self", self_id)
    for x in extra:
        if x.isdigit() and x not in ids:
            ids.append(x)
        elif not x.isdigit():
            print(f"[read_config] WARN ignoring invalid workspace id {x!r} from pcc.monitored_workspace")
    return ids


def main() -> None:
    args = parse_args(lambda p: p.add_argument("--monitored-workspace-ids", dest="monitored_workspace_ids",
                                               default="self"))
    self_id = current_workspace_id()
    param = args.monitored_workspace_ids or args.workspaces or "self"
    ids = resolve(param, lakebase_workspaces(args.project), self_id)
    value = ",".join(ids)
    print(f"[read_config] collector workspace {self_id}; monitored_workspace_ids = {value} (param {split_list(param)})")
    try:
        from databricks.sdk.runtime import dbutils  # type: ignore

        dbutils.jobs.taskValues.set(key=TASK_VALUE_KEY, value=value)
        print(f"[read_config] task value {TASK_VALUE_KEY} set")
    except Exception as e:  # noqa: BLE001 — outside a job run
        print(f"[read_config] (not in a job run, task value not set: {e})")


# spark_python_task runs the file without __file__ (and __name__ may differ) → run when not imported
if __name__ == "__main__" or globals().get("__file__") is None:
    main()
