"""Shared collector library (owner: collector-platform track).

Entry scripts run as serverless `spark_python_task`s, so `<root>/src` is NOT on sys.path when they start.
Every entry script begins with this bootstrap (copy it verbatim), then imports from `collector.common`:

    import os, sys
    _d = os.path.dirname(os.path.abspath(sys.argv[0])) if sys.argv and sys.argv[0] else os.getcwd()
    _ROOT = next((sys.argv[i + 1] for i, a in enumerate(sys.argv[:-1]) if a == "--root"), None)
    if _ROOT:
        sys.path.insert(0, os.path.join(_ROOT, "src"))
    else:
        while _d != os.path.dirname(_d) and not os.path.isdir(os.path.join(_d, "collector", "common")):
            _d = os.path.dirname(_d)
        sys.path.insert(0, _d)
    from collector.common.args import parse_args
    from collector.common import spark_io

    ...
    # serverless spark_python_task executes the file with __file__ = None (and __name__ may not be "__main__"):
    if __name__ == "__main__" or globals().get("__file__") is None:
        main()

Do not rely on __file__ in entry scripts (it is None on serverless); sys.argv[0] is the workspace path of the script.

Modules
- args.py       parse_args(extra=None, argv=None)            shared CLI flags
- spark_io.py   get_spark, fq, new_snapshot_id, workspace_ids, write_gold, record_run, upsert_coverage, run_task
- registry.py   SERVE_TABLES                                  every `serve: yes` table + its primary key / indexes
- lakebase.py   connect(project, branch, endpoint, database)  psycopg3 connection as the job identity
- pg_types.py   Spark → Postgres type map + DDL               (pure functions, used by load_serving)
- policy.py     sensitive privileges / broad grantees / audit action catalogue (mirrored by the app's default policy)
- uc.py         row-filter function SQL + app service-principal lookup (setup_uc and grant_app)
- audit_parse.py  pure system.access.audit row → privilege_events / provisioning_events parsers (audit_events.py)
- read_config.py / load_serving.py   entry scripts (tasks read_config, load_serving)
"""
