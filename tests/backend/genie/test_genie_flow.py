"""Ask Genie with a fake Conversation API: start → poll → query result; empty data_array → warehouse re-run
(read-only, LIMIT 500); timeout; failure; no space; and the READ-ONLY guarantees."""
from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

SID = "space123"
BASE = f"/api/2.0/genie/spaces/{SID}"
SQL = "SELECT billing_origin_product, SUM(billed_cost) AS billed FROM hls.platform_cc.cost_daily GROUP BY 1 ORDER BY 2 DESC"


@pytest.fixture
def genie(monkeypatch, workspace):
    """Space configured via settings; a scripted fake Conversation API on the fake workspace client."""
    from backend.core import config
    from backend.genie import service

    monkeypatch.setenv("PCC_GENIE_SPACE_ID", SID)
    config.reset_settings()
    service.reset()
    monkeypatch.setattr(service.time, "sleep", lambda s: None)
    state = {"polls": 0, "statuses": ["SUBMITTED", "EXECUTING_QUERY", "COMPLETED"], "data_array": [["APPS", "26210.5"]],
             "message": None}
    h = workspace.api_client.handlers
    h[("GET", BASE)] = lambda q: {"space_id": SID, "title": "Cost & Access analytics", "description": "d",
                                  "serialized_space": '{"version": 2, "config": {"sample_questions": '
                                                      '[{"id": "1", "question": ["What did we spend?"]}]}}'}
    h[("POST", f"{BASE}/start-conversation")] = lambda b: {"conversation_id": "c1", "message_id": "m1"}
    h[("POST", f"{BASE}/conversations/c1/messages")] = lambda b: {"id": "m2", "conversation_id": "c1"}

    def message(_q, mid="m1"):
        state["polls"] += 1
        st = state["statuses"][min(state["polls"] - 1, len(state["statuses"]) - 1)]
        if state["message"] is not None:
            return {**state["message"], "status": st}
        return {"id": mid, "status": st, "attachments": [
            {"attachment_id": "att1", "query": {"query": SQL, "description": "Billed cost by product",
                                                "query_result_metadata": {"row_count": 1}}},
            {"attachment_id": "att2", "text": {"content": "APPS is the top product."}},
            {"attachment_id": "att3", "suggested_questions": {"questions": ["And last month?"]}}]}

    h[("GET", f"{BASE}/conversations/c1/messages/m1")] = message
    h[("GET", f"{BASE}/conversations/c1/messages/m2")] = lambda q: message(q, "m2")
    h[("GET", f"{BASE}/conversations/c1/messages/m1/attachments/att1/query-result")] = lambda q: {
        "statement_response": {"manifest": {"schema": {"columns": [{"name": "billing_origin_product", "type_name": "STRING"},
                                                                   {"name": "billed", "type_name": "DOUBLE"}]},
                                            "total_row_count": len(state["data_array"])},
                               "result": {"data_array": state["data_array"]} if state["data_array"] else {}}}
    return state


def test_space_info(client, genie):
    d = client.get("/api/genie/space").json()
    assert d["source"] == "live" and d["data"]["available"] is True
    assert d["data"]["sample_questions"] == ["What did we spend?"]
    assert d["data"]["url"] == f"https://example.cloud.databricks.com/genie/rooms/{SID}"


def test_ask_end_to_end(client, genie, workspace):
    r = client.post("/api/genie/ask", json={"question": "  Which product   costs most? "})
    assert r.status_code == 200
    a = r.json()
    assert a["status"] == "COMPLETED" and a["conversation_id"] == "c1" and a["message_id"] == "m1"
    assert a["text"] == "APPS is the top product." and a["sql"] == SQL
    assert a["columns"] == ["billing_origin_product", "billed"] and a["rows"] == [["APPS", 26210.5]]
    assert a["rows_source"] == "genie" and a["suggested_questions"] == ["And last month?"] and a["read_only"] is True
    assert a["related_pages"][0]["route"] == "/cost/explorer"
    start = next(c for c in workspace.api_client.calls if c[1].endswith("start-conversation"))
    assert start[2] == {"content": "Which product costs most?"}
    assert genie["polls"] == 3
    assert all(path.startswith("/api/2.0/genie/") for _, path, _ in workspace.api_client.calls)   # nothing else is called


def test_follow_up_continues_the_conversation(client, genie):
    a = client.post("/api/genie/ask", json={"question": "and by workspace?", "conversation_id": "c1"}).json()
    assert a["status"] == "COMPLETED" and a["message_id"] == "m2"


def test_empty_data_array_is_rerun_on_the_warehouse(client, genie, fake_warehouse):
    genie["data_array"] = []
    calls = fake_warehouse(lambda sql, params: [{"billing_origin_product": "APPS", "billed": 26210.5},
                                                {"billing_origin_product": "SQL", "billed": 3100.0}])
    a = client.post("/api/genie/ask", json={"question": "Which product costs most?"}).json()
    assert a["status"] == "COMPLETED" and a["rows_source"] == "warehouse_rerun"
    assert a["rows"] == [["APPS", 26210.5], ["SQL", 3100.0]] and a["columns"] == ["billing_origin_product", "billed"]
    assert len(calls) == 1
    assert calls[0][0] == f"SELECT * FROM ({SQL}) AS genie_answer LIMIT 500"
    assert "service-principal quirk" in a["note"]


def test_non_read_only_sql_is_never_rerun(client, genie, fake_warehouse):
    genie["data_array"] = []
    genie["message"] = {"id": "m1", "attachments": [{"attachment_id": "att1", "query": {"query": "DROP TABLE x"}}]}
    calls = fake_warehouse(lambda sql, params: [])
    a = client.post("/api/genie/ask", json={"question": "drop it"}).json()
    assert a["status"] == "COMPLETED" and a["rows"] == [] and calls == []
    assert "not a single read-only SELECT" in a["note"]


def test_timeout_failure_and_errors_are_labelled_answers(client, genie, monkeypatch, workspace):
    from backend.genie import service

    genie["statuses"] = ["EXECUTING_QUERY"]
    monkeypatch.setattr(service, "POLL_TIMEOUT_S", 0.0)
    a = client.post("/api/genie/ask", json={"question": "slow?"})
    assert a.status_code == 200 and a.json()["status"] == "TIMEOUT" and a.json()["message_id"] == "m1"
    genie["statuses"] = ["FAILED"]
    genie["polls"] = 0
    genie["message"] = {"id": "m1", "error": {"error": "warehouse is stopped"}, "attachments": []}
    monkeypatch.setattr(service, "POLL_TIMEOUT_S", 5.0)
    a = client.post("/api/genie/ask", json={"question": "fails"}).json()
    assert a["status"] == "FAILED" and "warehouse is stopped" in a["text"]
    r = client.get("/api/genie/conversations/c1/messages/m1").json()
    assert r["status"] == "FAILED"

    def down(_):
        raise ConnectionError("genie API unreachable")

    workspace.api_client.handlers[("POST", f"{BASE}/start-conversation")] = down
    a = client.post("/api/genie/ask", json={"question": "anything"})
    assert a.status_code == 200 and a.json()["status"] == "ERROR" and "unreachable" in a.json()["text"]
    assert client.post("/api/genie/ask", json={"question": "   "}).status_code == 400


def test_no_space_is_unavailable_not_an_error(client):
    from backend.genie import service

    service.reset()
    d = client.get("/api/genie/space").json()
    assert d["data"]["available"] is False and "genie_space" in d["data"]["reason"]
    a = client.post("/api/genie/ask", json={"question": "hi"})
    assert a.status_code == 200 and a.json()["status"] == "UNAVAILABLE" and a.json()["suggested_questions"]


@pytest.mark.parametrize("sql,ok", [
    ("SELECT 1", True), ("select a from t;", True), ("WITH x AS (SELECT 1) SELECT * FROM x", True),
    ("-- comment\nSELECT 'drop table x' AS s", True), ("(SELECT 1) UNION (SELECT 2)", True),
    ("SELECT last_update, export_id FROM t", True),
    ("DROP TABLE t", False), ("SELECT 1; DELETE FROM t", False), ("WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x", False),
    ("UPDATE t SET a = 1", False), ("GRANT SELECT ON t TO x", False), ("", False), (None, False),
    ("MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE", False), ("OPTIMIZE t", False)])
def test_read_only_guard(sql, ok):
    from backend.genie.service import read_only_sql

    assert (read_only_sql(sql) is not None) is ok


def test_genie_imports_nothing_that_can_act():
    root = Path(__file__).resolve().parents[3] / "app" / "backend" / "genie"
    banned = ("backend.remediation", "backend.alerts", "backend.certification", "backend.core.writes", "backend.core.audit",
              "backend.cost.budgets", "backend.cost.recs", "backend.cost.mappings")
    for f in root.glob("*.py"):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [f"{node.module}.{a.name}" for a in node.names]
            for n in names:
                assert not any(n == b or n.startswith(b + ".") for b in banned), f"{f.name} imports {n}"
    code = ("import sys; sys.path.insert(0, 'app'); import backend.genie.router, backend.genie.service; "
            "bad = [m for m in sys.modules if m.startswith(('backend.remediation', 'backend.alerts', 'backend.core.writes'))]; "
            "print(bad); sys.exit(1 if bad else 0)")
    r = subprocess.run([sys.executable, "-c", code], check=False, cwd=Path(__file__).resolve().parents[3], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
