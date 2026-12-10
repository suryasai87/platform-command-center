"""Spark → Postgres type mapping and DDL generation."""
import pytest

from collector.common.pg_types import (canonical_pg_type, column_signature, create_table_sql, index_name, index_sql,
                                       is_complex, pg_type, usable_indexes)


@pytest.mark.parametrize("spark,pg", [
    ("string", "text"), ("boolean", "boolean"), ("tinyint", "smallint"), ("smallint", "smallint"),
    ("int", "integer"), ("bigint", "bigint"), ("float", "real"), ("double", "double precision"),
    ("decimal(38,6)", "numeric(38,6)"), ("decimal(12, 2)", "numeric(12,2)"), ("date", "date"),
    ("timestamp", "timestamptz"), ("timestamp_ntz", "timestamp"), ("binary", "bytea"),
    ("array<string>", "text"), ("map<string,string>", "text"), ("struct<a:int,b:string>", "text"),
    ("varchar(20)", "text"), ("void", "text"), ("something_new", "text"),
])
def test_pg_type(spark, pg):
    assert pg_type(spark) == pg


def test_complex_types_become_json_text():
    assert is_complex("array<struct<a:int>>") and is_complex("map<string,int>") and not is_complex("string")


@pytest.mark.parametrize("ours,theirs", [
    ("timestamptz", "timestamp with time zone"), ("timestamp", "timestamp without time zone"),
    ("numeric(38,6)", "numeric(38,6)"), ("double precision", "double precision"), ("integer", "integer"),
    ("text", "text"), ("boolean", "boolean"), ("smallint", "smallint"), ("bigint", "bigint"), ("real", "real"),
])
def test_canonical_matches_format_type(ours, theirs):
    assert canonical_pg_type(ours) == canonical_pg_type(theirs)


def test_create_table_sql_with_pk():
    ddl = create_table_sql("pcc_serving", "privilege_events",
                           [("event_id", "string"), ("event_time", "timestamp"), ("is_sensitive", "boolean"),
                            ("privileges_added", "string"), ("n", "decimal(10,2)")], ["event_id"])
    assert ddl.startswith('CREATE TABLE "pcc_serving"."privilege_events" (')
    assert '"event_id" text NOT NULL' in ddl
    assert '"event_time" timestamptz' in ddl and '"n" numeric(10,2)' in ddl
    assert 'CONSTRAINT "privilege_events_pkey" PRIMARY KEY ("event_id")' in ddl


def test_create_table_sql_without_pk_and_quoting():
    ddl = create_table_sql("pcc_serving", "cost_daily", [("usage_date", "date"), ('we"ird', "string")])
    assert "PRIMARY KEY" not in ddl and '"we""ird" text' in ddl


def test_create_table_sql_rejects_missing_pk():
    with pytest.raises(ValueError):
        create_table_sql("s", "t", [("a", "string")], ["b"])


def test_index_sql_and_long_names():
    assert index_sql("pcc_serving", "uc_grants", ["principal_key"]) == (
        'CREATE INDEX IF NOT EXISTS "uc_grants_principal_key_idx" ON "pcc_serving"."uc_grants" ("principal_key")')
    long = index_name("a_really_long_table_name_for_testing", ["first_long_column_name", "second_long_column_name"])
    assert len(long) <= 63


def test_usable_indexes_skips_missing_and_pk():
    cols = ["grant_key", "principal_key", "securable_full_name"]
    got = usable_indexes([["principal_key"], ["nope"], ["grant_key"], ["principal_key"]], cols, ["grant_key"])
    assert got == [["principal_key"]]


def test_column_signature():
    assert column_signature([("a", "bigint"), ("b", "array<string>")]) == [("a", "bigint"), ("b", "text")]
