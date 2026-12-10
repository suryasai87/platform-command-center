import datetime as dt

from collector.cost import labor

UTC = dt.timezone.utc


def ev(actor, t, service="clusters", action="edit", ua="Mozilla/5.0"):
    return {"actor": actor, "event_time": t, "service_name": service, "action_name": action, "user_agent": ua}


def test_buckets_are_distinct_15_minute_slots():
    t0 = dt.datetime(2026, 11, 3, 10, 0, tzinfo=UTC)
    events = [
        ev("ops@corp.example", t0),                                   # bucket 10:00
        ev("ops@corp.example", t0 + dt.timedelta(minutes=14, seconds=59)),  # same bucket
        ev("ops@corp.example", t0 + dt.timedelta(minutes=15)),        # 10:15
        ev("ops@corp.example", t0 + dt.timedelta(hours=3), "jobs", "changeJobAcl"),  # 13:00
    ]
    out = labor.aggregate(events)
    assert out == [{"month": "2026-11", "principal_name": "ops@corp.example", "principal_key": "USER:ops@corp.example",
                    "active_hours": 0.75, "action_count": 4}]


def test_excludes_service_principals_internal_calls_and_non_admin_actions():
    t0 = dt.datetime(2026, 11, 3, 10, 0, tzinfo=UTC)
    sp = "0a1b2c3d-4e5f-6789-abcd-ef0123456789"
    events = [
        ev(sp, t0),                                          # SP automation
        ev("u@corp.example", t0, ua="armeria/1.30.3-r2"),    # internal service call on behalf of a user
        ev("u@corp.example", t0, "jobs", "runStart"),        # running a job is not admin effort
        ev("u@corp.example", t0, "notebook", "runCommand"),
    ]
    assert labor.aggregate(events) == []


def test_month_split_and_case_folding():
    events = [ev("Admin@Corp.Example", dt.datetime(2026, 10, 31, 23, 50, tzinfo=UTC)),
              ev("admin@corp.example", dt.datetime(2026, 11, 1, 0, 5, tzinfo=UTC), "accounts", "addPrincipalToGroup")]
    out = labor.aggregate(events)
    assert [(r["month"], r["principal_name"], r["active_hours"]) for r in out] == [
        ("2026-10", "admin@corp.example", 0.25), ("2026-11", "admin@corp.example", 0.25)]


def test_roles():
    assert labor.role_for(True, True) == "metastore_admin"
    assert labor.role_for(True, False) == "workspace_admin"
    assert labor.role_for(None, None) == "operator"


def test_sql_filters_cover_every_action():
    sql = labor.action_filter_sql()
    for svc, actions in labor.LABOR_ACTIONS.items():
        assert f"service_name = '{svc}'" in sql
        for a in actions:
            assert f"'{a}'" in sql
    h = labor.human_filter_sql()
    assert "LIKE '%@%'" in h and "armeria/" in h
    assert labor.bucket_of(dt.datetime(2026, 1, 1, 0, 14, 59, tzinfo=UTC)) == labor.bucket_of(dt.datetime(2026, 1, 1, tzinfo=UTC))


def test_automatic_warehouse_start_is_not_effort():
    t0 = dt.datetime(2026, 11, 3, 10, 0, tzinfo=UTC)
    assert labor.aggregate([ev("u@corp.example", t0, "databrickssql", "startWarehouse",
                               ua="unknown/0.0.0 databricks-sdk-py/0.102.0")]) == []
    assert len(labor.aggregate([ev("u@corp.example", t0, "databrickssql", "editWarehouse")])) == 1
