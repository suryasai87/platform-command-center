"""Shared flags, workspace scope parsing, snapshot ids, DDL helpers."""
import datetime as dt

import pytest

from collector.common.args import parse_args, split_list
from collector.common.spark_io import (ddl_column_names, fq, new_snapshot_id, parse_workspace_list, snapshot_ts,
                                       sql_str)


def test_parse_args_defaults_and_extra():
    a = parse_args(lambda p: p.add_argument("--tables", default="all"),
                   argv=["--catalog", "cat", "--readers", " a@x , b ", "--tables", "x,y"])
    assert a.catalog == "cat" and a.schema == "platform_cc" and a.sandbox_schema == "platform_cc_sandbox"
    assert a.serving_schema == "pcc_serving" and a.workspaces == "self" and a.tables == "x,y"
    assert split_list(a.readers) == ["a@x", "b"]


def test_parse_args_tolerates_unknown_and_unresolved_refs(capsys):
    a = parse_args(argv=["--workspaces", "{{tasks.read_config.values.monitored_workspace_ids}}", "--new-flag", "1"])
    assert a.workspaces == "self"
    err = capsys.readouterr().err
    assert "unknown arguments" in err and "unresolved reference" in err


def test_split_list_dedupes():
    assert split_list("1, 2,,1;3") == ["1", "2", "3"]
    assert split_list(None) == []


@pytest.mark.parametrize("value,expected", [
    ("self", ["1602"]), ("self,42", ["1602", "42"]), ("42, self ,42", ["42", "1602"]), ("", ["1602"]),
    ("7,8", ["7", "8"]),
])
def test_parse_workspace_list(value, expected):
    assert parse_workspace_list(value, "1602") == expected


def test_parse_workspace_list_rejects_junk():
    with pytest.raises(ValueError):
        parse_workspace_list("12;drop table", "1")
    with pytest.raises(ValueError):
        parse_workspace_list("self", None)


def test_snapshot_ids_round_trip():
    t = dt.datetime(2026, 12, 9, 7, 5, 3, tzinfo=dt.timezone.utc)
    sid = new_snapshot_id(t)
    assert sid == "20261209070503" and snapshot_ts(sid) == t


def test_fq_backticks():
    class A:
        catalog, schema = "demo_catalog", "platform_cc"
    assert fq(A, "uc_grants") == "`demo_catalog`.`platform_cc`.`uc_grants`"
    assert fq(A, "x`y", schema="platform_cc_sandbox") == "`demo_catalog`.`platform_cc_sandbox`.`x``y`"


def test_ddl_column_names_and_sql_str():
    assert ddl_column_names("a STRING, `b c` MAP<STRING, INT>, d DECIMAL(10,2), e ARRAY<STRUCT<x:INT,y:INT>>") == [
        "a", "b c", "d", "e"]
    assert sql_str("it's") == "'it\\'s'"
