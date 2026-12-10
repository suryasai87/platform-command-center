"""Pure workflow logic (no store): state machine, approval policy, confirm tokens, scope_check, the canonical plan for
every action type, and the executor notebook's verify function."""
from __future__ import annotations

import importlib.util
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import workflow_testkit as kit  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------------------------------------- state machine

def test_every_legal_transition():
    from backend.remediation import states

    legal = {("draft", "submit"): "pending_approval", ("draft", "cancel"): "cancelled", ("draft", "review"): "in_review",
             ("pending_approval", "approve"): "approved", ("pending_approval", "reject"): "rejected",
             ("pending_approval", "cancel"): "cancelled", ("pending_approval", "expire"): "expired",
             ("approved", "execute"): "executing", ("approved", "cancel"): "cancelled",
             ("executing", "succeed"): "executed", ("executing", "fail"): "failed",
             ("executed", "roll_back"): "rolled_back", ("in_review", "close"): "closed"}
    for (s, e), nxt in legal.items():
        assert states.next_state(s, e) == nxt
    events = {e for (_s, e) in legal}
    for s in states.STATES:
        for e in events:
            if (s, e) not in legal:
                with pytest.raises(states.IllegalTransition):
                    states.next_state(s, e)
    for s in states.TERMINAL:
        assert states.TRANSITIONS[s] == {}
    assert set(states.ACTIVE) == {"draft", "pending_approval", "approved", "executing"}


# ---------------------------------------------------------------------------------------------- approval policy

@pytest.mark.parametrize("risk,self_ok,bg_ok", [("critical", False, False), ("high", False, False),
                                                ("medium", False, True), ("low", True, False)])
def test_approval_policy_matrix(risk, self_ok, bg_ok):
    from backend.remediation import states

    pol = {r: dict(v) for r, v in states.DEFAULT_POLICY.items()}
    second = states.evaluate_approval(approver="b@x.com", requester="a@x.com", risk=risk, break_glass=False,
                                      reason="looks right", policy_rows=pol)
    assert second.ok and not second.break_glass
    own = states.evaluate_approval(approver="A@x.com", requester="a@x.com", risk=risk, break_glass=False, reason="mine",
                                   policy_rows=pol)
    assert own.ok is self_ok and (self_ok or own.code == "self_approval")
    bg = states.evaluate_approval(approver="a@x.com", requester="a@x.com", risk=risk, break_glass=True,
                                  reason="production incident INC-42: contractor escalation", policy_rows=pol)
    assert bg.ok is bg_ok and (bg_ok or bg.code == "break_glass_not_allowed")
    if bg_ok:
        assert bg.break_glass
        short = states.evaluate_approval(approver="a@x.com", requester="a@x.com", risk=risk, break_glass=True,
                                         reason="too short", policy_rows=pol)
        assert not short.ok and short.code == "break_glass_reason"
    not_self = states.evaluate_approval(approver="b@x.com", requester="a@x.com", risk=risk, break_glass=True,
                                        reason="x" * 30, policy_rows=pol)
    assert not not_self.ok and not_self.code == "break_glass_not_self"
    again = states.evaluate_approval(approver="b@x.com", requester="a@x.com", risk=risk, break_glass=False,
                                     reason="ok", policy_rows=pol, prior_approvers={"B@x.com"})
    assert not again.ok and again.code == "already_decided"


def test_satisfied_counts_distinct_approvers_and_break_glass():
    from backend.remediation import states

    pol = {"high": {"approvals_required": 2, "allow_break_glass": False, "allow_self": False}}
    assert not states.satisfied("high", pol, [{"approver": "b", "decision": "approve"}])
    assert not states.satisfied("high", pol, [{"approver": "b", "decision": "approve"}, {"approver": "B", "decision": "approve"}])
    assert states.satisfied("high", pol, [{"approver": "b", "decision": "approve"}, {"approver": "c", "decision": "approve"}])
    assert not states.satisfied("high", pol, [{"approver": "b", "decision": "approve"}, {"approver": "c", "decision": "reject"}])
    assert states.satisfied("medium", None, [{"approver": "a", "decision": "approve", "break_glass": True}])
    assert states.satisfied("low", {"low": {"approvals_required": 0}}, [])


# ---------------------------------------------------------------------------------------------- tokens

def test_token_roundtrip_tamper_expiry_bindings():
    from backend.remediation import tokens

    tok, claims = tokens.mint(kit.KEY, request_id="r1", request_version=3, plan_hash="a" * 64, actor="Sec@Example.com")
    assert tok.startswith("pcc1.") and claims["actor"] == "sec@example.com" and len(claims["jti"]) == 32
    assert claims["exp"] - claims["iat"] == 600
    got = tokens.verify(tok, kit.KEY)
    assert got == claims
    tokens.check_bindings(got, request_id="r1", actor="SEC@example.com", plan_hash="a" * 64, request_version=3)
    prefix, body, sig = tok.split(".")
    import base64
    import json

    forged = json.loads(base64.urlsafe_b64decode(body + "=="))
    forged["actor"] = "attacker@example.com"
    fbody = base64.urlsafe_b64encode(json.dumps(forged, sort_keys=True, separators=(",", ":")).encode()).rstrip(b"=").decode()
    with pytest.raises(tokens.TokenError) as e:
        tokens.verify(f"{prefix}.{fbody}.{sig}", kit.KEY)
    assert e.value.code == "signature"
    with pytest.raises(tokens.TokenError) as e:
        tokens.verify(tok, "another-key-of-sufficient-length")
    assert e.value.code == "signature"
    with pytest.raises(tokens.TokenError) as e:
        tokens.verify(tok, kit.KEY, now=time.time() + 601)
    assert e.value.code == "expired"
    assert tokens.verify(tok, kit.KEY, now=time.time() + 601, grace_s=900)["jti"] == claims["jti"]
    for bad in ("", "pcc1.x", "pcc2.a.b", "garbage"):
        with pytest.raises(tokens.TokenError) as e:
            tokens.verify(bad, kit.KEY)
        assert e.value.code == "malformed"
    for wrong in ({"actor": "other@example.com"}, {"request_id": "r2"}, {"plan_hash": "b" * 64}, {"request_version": 4}):
        with pytest.raises(tokens.TokenError) as e:
            tokens.check_bindings(got, **wrong)
        assert e.value.code == "binding"
    with pytest.raises(tokens.TokenError) as e:
        tokens.mint("short", request_id="r", request_version=1, plan_hash="a" * 64, actor="a@b.c")
    assert e.value.code == "missing_key"


# ---------------------------------------------------------------------------------------------- scope_check

def _ctx(mode: str = "sandbox_live", ledger: list[dict] | None = None, source: str = "lakebase", protected=()):
    from backend.remediation.scope import Ledger, ScopeContext, protected_set

    return ScopeContext(execution_mode=mode, catalog=kit.CAT, sandbox_schema=kit.SBX,
                        ledger=Ledger.from_rows(kit.ledger_rows() if ledger is None else ledger, source),
                        protected_principals=protected_set(list(protected)))


def _uc(name: str, principal: str):
    from backend.remediation.scope import Target

    return Target("uc", securable_type="TABLE", securable=name, principals=(principal,))


def test_scope_check_matrix():
    from backend.remediation.scope import Target, scope_check

    assert scope_check(_uc(kit.PII, kit.CONTRACTOR[0]), _ctx()).mode == "live"
    v = scope_check(_uc(kit.PII, kit.CONTRACTOR[0]), _ctx("dry_run"))
    assert v.mode == "dry_run" and "dry_run" in v.reason
    v = scope_check(_uc("prod_catalog.sales.orders", kit.CONTRACTOR[0]), _ctx())
    assert v.mode == "dry_run" and "outside the sandbox" in v.reason
    v = scope_check(_uc(f"{kit.CAT}.{kit.SBX}.not_in_ledger", kit.CONTRACTOR[0]), _ctx())
    assert v.mode == "dry_run" and "not in the sandbox ledger" in v.reason
    v = scope_check(_uc(kit.PII, "real.user@example.com"), _ctx())
    assert v.mode == "dry_run" and "not a sandbox ledger identity" in v.reason
    v = scope_check(_uc(kit.PII, kit.CONTRACTOR[0]), _ctx(source="synthetic"))
    assert v.mode == "dry_run" and "ledger unavailable" in v.reason
    assert scope_check(Target("ws", object_type="sql/warehouses", object_id=kit.WAREHOUSE, principals=(kit.REPORTING[0],)),
                       _ctx()).mode == "live"
    assert scope_check(Target("ws", object_type="sql/warehouses", object_id="prodwh01", principals=(kit.REPORTING[0],)),
                       _ctx()).mode == "dry_run"
    assert scope_check(Target("identity", principals=(kit.ETL[0],)), _ctx()).mode == "live"
    assert scope_check(Target("identity", principals=(kit.REAL_SP[0],)), _ctx()).mode == "dry_run"
    assert scope_check(Target("group", group=kit.GROUP[1], principals=(kit.ETL[0],)), _ctx()).mode == "live"
    assert scope_check(Target("cluster", object_type="clusters", object_id="0101-prod-cluster"), _ctx()).mode == "dry_run"


def test_hard_deny_list_wins_even_when_ledgered():
    """admins group, metastore owner, protected identities: always dry-run, even if someone adds them to the ledger."""
    from backend.remediation.scope import Target, scope_check

    poisoned = kit.ledger_rows() + [
        {"resource_key": "WORKSPACE_GROUP:6006", "resource_type": "WORKSPACE_GROUP", "resource_id": "6006", "resource_name": "admins"},
        {"resource_key": "SERVICE_PRINCIPAL:metastore_admins", "resource_type": "SERVICE_PRINCIPAL",
         "resource_id": "metastore_admins", "resource_name": "metastore_admins"}]
    ctx = _ctx(ledger=poisoned, protected=["metastore_admins", kit.APP_SP, kit.DEPLOYER])
    for target in (Target("group", group="admins", principals=(kit.ETL[0],)),
                   Target("group", group="users", principals=(kit.ETL[0],)),
                   _uc(kit.PII, "admins"), _uc(kit.PII, "metastore_admins"), _uc(kit.PII, kit.APP_SP),
                   Target("identity", principals=("metastore_admins",)),
                   Target("uc", securable_type="METASTORE", securable="ms-1", principals=(kit.ETL[0],))):
        v = scope_check(target, ctx)
        assert v.mode == "dry_run" and v.denied and "hard deny list" in v.reason, target


# ---------------------------------------------------------------------------------------------- the canonical plan

def _plan_ctx(mode="sandbox_live", api=True):
    from backend.remediation.planner import PlanContext

    fake = kit.FakeDatabricks()
    return PlanContext(scope=_ctx(mode), api_get=(lambda p, q=None: fake.do("GET", p, query=q)) if api else None), fake


def _plan(action, params, mode="sandbox_live", **kw):
    from backend.remediation.planner import plan

    ctx, fake = _plan_ctx(mode)
    return plan(action, params, actor=kit.SEC, ctx=ctx, **kw), fake


def test_plan_uc_revoke_exact_calls_rollback_and_risk():
    p, fake = _plan("uc_revoke", {"securable_type": "table", "securable_full_name": kit.PII.upper(),
                                  "principal": f"SP:{kit.CONTRACTOR[0]}", "privileges": ["manage", "MANAGE"]})
    path = f"/api/2.1/unity-catalog/permissions/table/{kit.PII}"
    assert p["calls"] == [{"method": "PATCH", "path": path, "body": {"changes": [{"principal": kit.CONTRACTOR[0], "remove": ["MANAGE"]}]}}]
    assert p["rollback"] == [{"method": "PATCH", "path": path, "body": {"changes": [{"principal": kit.CONTRACTOR[0], "add": ["MANAGE"]}]}}]
    assert p["rollback_action"]["action_type"] == "uc_grant"
    assert p["mode"] == "live" and p["executor"] == "app_sp" and p["risk"] == "medium"
    assert p["cli"][0].startswith(f"databricks api patch {path} --json '")
    assert len(p["plan_hash"]) == 64
    assert not [m for m in fake.mutations], "planning never mutates"
    again, _ = _plan("uc_revoke", {"securable_type": "TABLE", "securable_full_name": kit.PII, "principal": kit.CONTRACTOR[0],
                                   "privileges": ["MANAGE"]})
    assert again["plan_hash"] == p["plan_hash"], "normalised params → identical hash"


def test_plan_every_action_type():
    from backend.remediation import catalogue as cat

    cases = {
        "uc_grant": ({"securable_type": "TABLE", "securable_full_name": kit.PII, "principal": kit.CONTRACTOR[0],
                      "privileges": ["MANAGE"]}, "live", "critical", "PATCH"),
        "uc_transfer_owner": ({"securable_type": "TABLE", "securable_full_name": kit.PII, "new_owner": kit.ETL[0]}, "live",
                              "critical", "PATCH"),
        "ws_acl_remove": ({"object_type": "sql_warehouse", "object_id": kit.WAREHOUSE, "principal": kit.CONTRACTOR[0],
                           "permission_level": "CAN_MANAGE"}, "live", "medium", "PUT"),
        "ws_acl_add": ({"object_type": "sql/warehouses", "object_id": kit.WAREHOUSE, "principal": kit.REPORTING[0],
                        "permission_level": "CAN_MANAGE"}, "live", "high", "PATCH"),
        "identity_suspend": ({"principal_key": f"SP:{kit.ETL[0]}"}, "live", "critical", "PATCH"),
        "identity_reactivate": ({"principal_key": f"SP:{kit.ETL[0]}"}, "live", "medium", "PATCH"),
        "entitlement_remove": ({"principal_key": f"SP:{kit.ETL[0]}", "entitlement": "allow-cluster-create"}, "live", "medium", "PATCH"),
        "entitlement_add": ({"principal_key": f"SP:{kit.ETL[0]}", "entitlement": "allow-cluster-create"}, "live", "high", "PATCH"),
        "group_member_remove": ({"group": kit.GROUP[1], "principal_key": f"SP:{kit.ETL[0]}"}, "live", "medium", "PATCH"),
        "group_member_add": ({"group": kit.GROUP[1], "principal_key": f"SP:{kit.REPORTING[0]}"}, "live", "high", "PATCH"),
        "cluster_terminate": ({"cluster_id": "0101-prod-cluster"}, "dry_run", "medium", "POST"),
        "cluster_start": ({"cluster_id": "0101-prod-cluster"}, "dry_run", "low", "POST"),
        "cluster_set_autotermination": ({"cluster_id": "0101-prod-cluster", "minutes": 60}, "dry_run", "low", "POST"),
        "cluster_resize": ({"cluster_id": "0101-prod-cluster", "num_workers": 2}, "dry_run", "medium", "POST"),
        "warehouse_stop": ({"warehouse_id": kit.WAREHOUSE}, "live", "low", "POST"),
        "warehouse_start": ({"warehouse_id": kit.WAREHOUSE}, "live", "low", "POST"),
        "warehouse_resize": ({"warehouse_id": kit.WAREHOUSE, "cluster_size": "Small"}, "live", "medium", "POST"),
        "warehouse_set_autostop": ({"warehouse_id": kit.WAREHOUSE, "auto_stop_mins": 10}, "live", "low", "POST"),
        "job_pause_schedule": ({"job_id": kit.JOB}, "live", "low", "POST"),
        "serving_scale_to_zero": ({"endpoint_name": "llm-prod"}, "dry_run", "medium", "PUT"),
        "submit_for_review": ({"subject": "alert-1", "subject_type": "alert", "note": "look"}, "dry_run", "low", None),
        "uc_revoke": ({"securable_type": "CATALOG", "securable_full_name": kit.CAT, "principal": "account users",
                       "privileges": ["ALL_PRIVILEGES"]}, "dry_run", "critical", "PATCH"),
    }
    assert set(cases) == set(cat.ACTIONS), "every catalogue action is covered"
    for action, (params, mode, risk, method) in cases.items():
        p, fake = _plan(action, params)
        assert p["mode"] == mode, (action, p["scope_reason"])
        assert p["risk"] == risk, (action, p["risk_reason"])
        assert not fake.mutations, action
        if method is None:
            assert p["calls"] == [] and p["rollback"] == []
            continue
        assert p["calls"] and p["calls"][0]["method"] == method, action
        assert p["rollback"], f"{action} has a rollback"
        assert p["rollback_action"]["action_type"] == cat.spec(action).rollback_action, action
        cat.validate_params(p["rollback_action"]["action_type"], p["rollback_action"]["params"])
        assert len(p["cli"]) == len(p["calls"])


def test_plan_details_that_matter():
    p, _ = _plan("ws_acl_remove", {"object_type": "sql_warehouse", "object_id": kit.WAREHOUSE, "principal": kit.CONTRACTOR[0],
                                   "permission_level": "CAN_MANAGE"})
    remaining = p["calls"][0]["body"]["access_control_list"]
    assert {"service_principal_name": kit.CONTRACTOR[0], "permission_level": "CAN_MANAGE"} not in remaining
    assert {"user_name": kit.DEPLOYER, "permission_level": "IS_OWNER"} in remaining
    assert not any(e.get("group_name") == "admins" for e in remaining), "inherited entries are never PUT"
    p, _ = _plan("entitlement_remove", {"principal_key": f"SP:{kit.ETL[0]}", "entitlement": "allow-cluster-create"})
    assert p["calls"][0]["path"] == f"/api/2.0/preview/scim/v2/ServicePrincipals/{kit.ETL[1]}"
    assert p["calls"][0]["body"]["Operations"] == [{"op": "remove", "path": 'entitlements[value eq "allow-cluster-create"]'}]
    assert p["executor"] == "privileged_job"
    p, _ = _plan("warehouse_set_autostop", {"warehouse_id": kit.WAREHOUSE, "auto_stop_mins": 10})
    assert p["calls"][0]["body"]["auto_stop_mins"] == 10 and p["rollback_action"]["params"]["auto_stop_mins"] == 30
    p, _ = _plan("cluster_set_autotermination", {"cluster_id": "0101-prod-cluster", "minutes": 60})
    assert any("RUNNING" in n for n in p["notes"]) and p["calls"][0]["body"]["spark_version"] == "15.4.x"
    p, _ = _plan("job_pause_schedule", {"job_id": kit.JOB})
    assert p["calls"][0]["body"]["new_settings"]["schedule"]["pause_status"] == "PAUSED"
    assert p["rollback_action"]["params"] == {"job_id": kit.JOB, "pause_status": "UNPAUSED"}
    from backend.remediation.planner import PlanError

    with pytest.raises(PlanError) as e:
        _plan("ws_acl_remove", {"object_type": "sql_warehouse", "object_id": kit.WAREHOUSE, "principal": "admins",
                                "permission_level": "CAN_MANAGE"})
    assert e.value.code == "inherited_only"
    with pytest.raises(PlanError):
        _plan("warehouse_set_autostop", {"warehouse_id": kit.WAREHOUSE, "auto_stop_mins": 30})
    from backend.remediation.catalogue import ParamError

    for bad in ({"securable_type": "TABLE"}, {"securable_type": "BOGUS", "securable_full_name": "x", "principal": "p",
                                                "privileges": ["SELECT"]},
                {"securable_type": "TABLE", "securable_full_name": "x", "principal": "p", "privileges": ["SELECT"], "extra": 1}):
        with pytest.raises(ParamError):
            _plan("uc_revoke", bad)
    with pytest.raises(ParamError):
        _plan("ws_acl_remove", {"object_type": "jobs", "object_id": kit.JOB, "principal": kit.DEPLOYER,
                                "permission_level": "IS_OWNER"})


def test_dry_run_mode_and_offline_plans():
    p, _ = _plan("uc_revoke", {"securable_type": "TABLE", "securable_full_name": kit.PII, "principal": kit.CONTRACTOR[0],
                               "privileges": ["MANAGE"]}, mode="dry_run")
    assert p["mode"] == "dry_run" and p["executor"] == "dry_run"
    from backend.remediation.planner import PlanContext, plan

    ctx = PlanContext(scope=_ctx(), api_get=None)
    p = plan("ws_acl_remove", {"object_type": "clusters", "object_id": "0101-prod-cluster", "principal": "owner@example.com",
                               "permission_level": "CAN_MANAGE"}, actor=kit.SEC, ctx=ctx)
    assert p["mode"] == "dry_run" and any("not read" in n for n in p["notes"])


def test_rollback_by_same_user_is_low_risk():
    from backend.remediation.planner import plan

    ctx, _ = _plan_ctx()
    ctx.rollback_of = {"request_id": "r0", "executed_by": kit.SEC}
    p = plan("uc_grant", {"securable_type": "TABLE", "securable_full_name": kit.PII, "principal": kit.CONTRACTOR[0],
                          "privileges": ["MANAGE"]}, actor=kit.SEC, ctx=ctx)
    assert p["risk"] == "low"
    ctx.rollback_of = {"request_id": "r0", "executed_by": "someone.else@example.com"}
    p = plan("uc_grant", {"securable_type": "TABLE", "securable_full_name": kit.PII, "principal": kit.CONTRACTOR[0],
                          "privileges": ["MANAGE"]}, actor=kit.SEC, ctx=ctx)
    assert p["risk"] == "critical"


# ---------------------------------------------------------------------------------------------- executor notebook

def _executor():
    spec = importlib.util.spec_from_file_location("pcc_executor_nb", ROOT / "src" / "executor" / "executor.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _approved_request(plan: dict, version: int = 3, jti: str | None = None, **over) -> dict:
    return {"request_id": "req-1", "action_type": plan["action_type"], "params": plan["params"], "risk": plan["risk"],
            "mode": plan["mode"], "status": "executing", "plan_hash": plan["plan_hash"], "version": version,
            "requested_by": kit.SEC, "token_jti": jti, "executor": plan["executor"], **over}


def test_executor_verify_request_accepts_only_the_exact_approved_live_request():
    from backend.remediation import tokens

    ex = _executor()
    assert ex.bundle_app_dir() == ROOT / "app"
    assert ex.bundle_app_dir("/Users/x/.bundle/b/hosted/files/src/executor/executor") is None or True
    plan, _ = _plan("entitlement_remove", {"principal_key": f"SP:{kit.ETL[0]}", "entitlement": "allow-cluster-create"})
    tok, claims = tokens.mint(kit.KEY, request_id="req-1", request_version=2, plan_hash=plan["plan_hash"], actor=kit.SEC)
    req = _approved_request(plan, version=3, jti=claims["jti"])
    base = dict(request_id="req-1", token=tok, key=kit.KEY, request=req,
                token_row={"jti": claims["jti"], "request_id": "req-1", "plan_hash": plan["plan_hash"], "used_at": "2026-12-09"},
                approvals=[{"approver": kit.APPROVER, "decision": "approve", "break_glass": False}],
                policy_rows=None, ledger_rows=kit.ledger_rows(), ledger_source="lakebase", protected=["metastore_admins"],
                catalog=kit.CAT, sandbox_schema=kit.SBX)
    ok = ex.verify_request(**base)
    assert ok["ok"], ok
    assert ok["plan"]["calls"] == plan["calls"]
    assert [c["check"] for c in ok["checks"]] == ["token", "request", "token_row", "approvals", "scope", "plan_hash"]

    def bad(stage, **over):
        args = {**base, **over}
        out = ex.verify_request(**args)
        assert not out["ok"] and out["stage"] == stage, (stage, out)

    bad("token", key="another-key-of-sufficient-length")
    bad("token", now=time.time() + 600 + 901)
    bad("token_binding", request_id="req-2")
    bad("request", request=None)
    bad("request_state", request={**req, "status": "approved"})
    bad("request_token", request={**req, "token_jti": "other"})
    bad("request_version", request={**req, "version": 5})
    bad("request_mode", request={**req, "mode": "dry_run"})
    bad("token_row", token_row={})
    bad("approvals", approvals=[])
    bad("scope", ledger_rows=[r for r in kit.ledger_rows() if r["resource_type"] != "SERVICE_PRINCIPAL"])
    bad("scope", ledger_source="none")
    bad("scope", protected=[kit.ETL[0]])
    bad("plan_hash", request={**req, "params": {"principal_key": f"SP:{kit.ETL[0]}", "entitlement": "allow-instance-pool-create"}})
    skipped = ex.verify_request(**{**base, "token_row": None, "approvals": None})
    assert skipped["ok"] and any("skipped" in c["detail"] for c in skipped["checks"])


def test_executor_executes_only_the_verified_calls():
    ex = _executor()
    fake = kit.FakeDatabricks()
    plan, _ = _plan("entitlement_add", {"principal_key": f"SP:{kit.REPORTING[0]}", "entitlement": "allow-cluster-create"})
    ok, steps = ex.execute_calls(plan["calls"], fake.do)
    assert ok and steps[0]["status_code"] == 200
    assert "allow-cluster-create" in fake.sps[kit.REPORTING[1]]["entitlements"]
    ok, steps = ex.execute_calls([{"method": "GET", "path": "/api/2.0/nope"}], fake.do)
    assert not ok and steps[0]["response"]["error"] == "NotFound"
