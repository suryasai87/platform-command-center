"""Permissions API parsing, sensitivity, retry/backoff and the bounded collector (fake API — no network)."""
import pytest

from collector.security import acls
from sec_fixtures import SP1, estate

PERM_RESP = {
    "object_id": "/jobs/42", "object_type": "job",
    "access_control_list": [
        {"user_name": "Alice@Example.com", "display_name": "Alice",
         "all_permissions": [{"permission_level": "IS_OWNER", "inherited": False}]},
        {"group_name": "admins",
         "all_permissions": [{"permission_level": "CAN_MANAGE", "inherited": True,
                              "inherited_from_object": ["/jobs/"]}]},
        {"service_principal_name": SP1, "display_name": "etl-bot",
         "all_permissions": [{"permission_level": "CAN_MANAGE_RUN", "inherited": False}]},
        {"group_name": "users", "all_permissions": [{"permission_level": "CAN_VIEW", "inherited": False}]},
    ],
}


def test_parse_permissions_rows_owner_inherited_and_sensitivity():
    _, _, _, d, _ = estate()
    obj = {"object_type": "job", "object_id": "42", "object_name": "nightly", "run_as_key": "USER:alice@example.com"}
    rows = acls.parse_permissions(PERM_RESP, obj, d)
    by = {(r["principal_key"], r["permission_level"]): r for r in rows}
    assert len(rows) == 4
    owner = by[("USER:alice@example.com", "IS_OWNER")]
    assert owner["object_owner"] == "alice@example.com" and owner["is_sensitive"] and not owner["inherited"]
    adm = by[("GROUP:admins", "CAN_MANAGE")]
    assert adm["inherited"] is True and adm["inherited_from_object"] == "/jobs/" and adm["is_sensitive"]
    # CAN_MANAGE_RUN on a job that runs as someone else is sensitive
    assert by[(f"SP:{SP1}", "CAN_MANAGE_RUN")]["is_sensitive"] is True
    assert by[("GROUP:users", "CAN_VIEW")]["is_sensitive"] is False
    # stable keys
    again = acls.parse_permissions(PERM_RESP, obj, d)
    assert [r["acl_key"] for r in rows] == [r["acl_key"] for r in again]
    assert len({r["acl_key"] for r in rows}) == 4


def test_can_manage_run_on_own_run_as_is_not_sensitive():
    assert acls.is_sensitive_acl("job", "CAN_MANAGE_RUN", "SP:x", "SP:x") is False
    assert acls.is_sensitive_acl("job", "CAN_MANAGE_RUN", "SP:x", None) is False
    assert acls.is_sensitive_acl("tokens", "CAN_USE", "GROUP:users", None) is True
    assert acls.is_sensitive_acl("cluster", "CAN_RESTART", "USER:a", None) is False


def test_parse_secret_acls():
    _, _, _, d, _ = estate()
    resp = {"items": [{"principal": "users", "permission": "READ"}, {"principal": "bob@example.com",
                                                                     "permission": "MANAGE"}]}
    rows = acls.parse_secret_acls(resp, {"object_type": "secret_scope", "object_id": "prod-keys"}, d)
    by = {r["principal_key"]: r for r in rows}
    assert by["USER:bob@example.com"]["is_sensitive"] and by["USER:bob@example.com"]["permission_level"] == "MANAGE"
    assert by["GROUP:users"]["is_sensitive"] is False and by["GROUP:users"]["object_type"] == "secret_scope"


class Boom(Exception):
    def __init__(self, msg, status_code=None):
        super().__init__(msg)
        self.status_code = status_code


def test_retry_on_429_then_success():
    calls = []

    def fn():
        calls.append(1)
        if len(calls) < 3:
            raise Boom("Too Many Requests", 429)
        return {"ok": True}

    assert acls.call_with_retry(fn, sleep=lambda s: None) == {"ok": True}
    assert len(calls) == 3


def test_no_retry_on_permission_denied_and_gives_up_after_attempts():
    calls = []

    def denied():
        calls.append(1)
        raise Boom("PERMISSION_DENIED: nope", 403)

    with pytest.raises(Boom):
        acls.call_with_retry(denied, sleep=lambda s: None)
    assert len(calls) == 1
    n = []

    def always_500():
        n.append(1)
        raise Boom("INTERNAL_ERROR", 500)

    with pytest.raises(Boom):
        acls.call_with_retry(always_500, attempts=4, sleep=lambda s: None)
    assert len(n) == 4
    assert acls.is_retryable(Exception("503 Service Unavailable")) is True
    assert acls.is_retryable(Exception("RESOURCE_DOES_NOT_EXIST: x")) is False


def fake_api(fail_ids=()):
    pages = {
        "/api/2.1/clusters/list": [{"clusters": [{"cluster_id": "c1", "cluster_name": "shared"}],
                                    "next_page_token": "p2"},
                                   {"clusters": [{"cluster_id": "c2", "cluster_name": "ml"}]}],
    }
    seen = {}

    def api(method, path, query=None):
        assert method == "GET", "collector must be read-only"
        if path in pages:
            i = 1 if (query or {}).get("page_token") else 0
            return pages[path][i]
        if path == "/api/2.2/jobs/list":
            return {"jobs": [{"job_id": 7, "settings": {"name": "j", "run_as": {"user_name": "bob@example.com"}}}]}
        if path == "/api/2.0/secrets/scopes/list":
            return {"scopes": [{"name": "s1"}]}
        if path == "/api/2.0/secrets/acls/list":
            return {"items": [{"principal": "users", "permission": "MANAGE"}]}
        if path == "/api/2.0/workspace/get-status":
            return {"object_id": 5 if query["path"] == "/Shared" else 6}
        if path == "/api/2.0/workspace/list":
            if query["path"] == "/Shared":
                return {"objects": [{"object_type": "DIRECTORY", "object_id": 50, "path": "/Shared/team"},
                                    {"object_type": "NOTEBOOK", "object_id": 51, "path": "/Shared/nb"}]}
            return {"objects": [{"object_type": "DIRECTORY", "object_id": 60, "path": "/Repos/a@example.com"}]}
        if path.startswith("/api/2.0/permissions/"):
            oid = path.rsplit("/", 1)[-1]
            if oid in fail_ids:
                raise Boom("PERMISSION_DENIED", 403)
            if path.endswith("authorization/passwords"):
                raise Boom("ACLs for passwords are disabled or not available in this tier", 400)
            return {"access_control_list": [{"group_name": "users", "all_permissions": [
                {"permission_level": "CAN_MANAGE" if oid == "c1" else "CAN_VIEW", "inherited": False}]}]}
        seen[path] = seen.get(path, 0) + 1
        return {}

    return api


def test_collect_workspace_acls_bounded_and_failure_counted():
    _, _, _, d, _ = estate()
    rows, stats = acls.collect_workspace_acls(fake_api(fail_ids={"c2"}), d, max_workers=4)
    assert stats["cluster"]["objects"] == 2 and stats["cluster"]["ok"] == 1 and stats["cluster"]["failed"] == 1
    assert stats["passwords"]["failed"] == 0 and stats["passwords"]["not_applicable"] == 1
    assert "disabled" in stats["passwords"]["errors"][0]
    assert stats["directory"]["objects"] == 4          # /Shared, /Shared/team, /Repos, /Repos/<user> (no notebooks)
    assert stats["secret_scope"]["rows"] == 1
    types = {r["object_type"] for r in rows}
    assert {"cluster", "job", "secret_scope", "directory", "tokens"} <= types
    job = [r for r in rows if r["object_type"] == "job"][0]
    assert job["object_id"] == "7"
    flagged = acls.flag_rows(rows, {"GROUP:users"}, {("cluster", "c1")})
    c1 = [r for r in flagged if r["object_id"] == "c1"][0]
    assert c1["is_broad_grantee"] and c1["is_sandbox"] and c1["is_sensitive"]


def test_list_failure_is_recorded_not_raised():
    _, _, _, d, _ = estate()
    base = fake_api()

    def api(method, path, query=None):
        if path == "/api/2.0/lakeview/dashboards":
            raise Boom("PERMISSION_DENIED", 403)
        return base(method, path, query)

    rows, stats = acls.collect_workspace_acls(api, d, max_workers=2)
    assert stats["dashboard"]["list_failed"] is True and "list failed" in stats["dashboard"]["errors"][0]
    assert rows


def test_sandbox_object_set_from_ledger():
    ledger = [{"resource_type": "SQL_WAREHOUSE", "resource_id": "wh1"}, {"resource_type": "JOB", "resource_id": 9},
              {"resource_type": "UC_TABLE", "resource_id": "c.s.t"}]
    assert acls.sandbox_object_set(ledger) == {("sql_warehouse", "wh1"), ("job", "9")}
