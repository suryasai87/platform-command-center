"""Sensitive-privilege policy and the row-filter function SQL."""
import pytest

from collector.common import policy
from collector.common.uc import normalize_readers, reader_function_sql


@pytest.mark.parametrize("priv,stype,expected", [
    ("OWNER", "TABLE", True), ("MANAGE", "SCHEMA", True), ("ALL PRIVILEGES", "CATALOG", True),
    ("all_privileges", "TABLE", True), ("CREATE_CATALOG", "METASTORE", True), ("MODIFY", "CATALOG", True),
    ("MODIFY", "METASTORE", True), ("MODIFY", "TABLE", False), ("SELECT", "TABLE", False),
    ("USE_CATALOG", "CATALOG", False), ("USE_MARKETPLACE_ASSETS", "METASTORE", False),
    ("EXTERNAL_USE_SCHEMA", "SCHEMA", True), ("WRITE_FILES", "EXTERNAL_LOCATION", True),
])
def test_sensitive_uc_privileges(priv, stype, expected):
    assert policy.is_sensitive_uc_privilege(priv, stype) is expected


def test_sensitive_acl_levels():
    assert policy.is_sensitive_acl_level("CAN_MANAGE") and policy.is_sensitive_acl_level("Owner")
    assert policy.is_sensitive_acl_level("manage") and not policy.is_sensitive_acl_level("CAN_VIEW")


def test_reader_function_sql():
    s = reader_function_sql("demo_catalog", "platform_cc", ["B@x.io", "a1b2c3d4-0000-1111-2222-333344445555", "b@x.io"])
    assert s.startswith("CREATE OR REPLACE FUNCTION `demo_catalog`.`platform_cc`.`pcc_reader`() RETURNS BOOLEAN")
    assert "RETURN is_member('admins') OR lower(current_user()) IN ('a1b2c3d4-0000-1111-2222-333344445555', 'b@x.io')" in s


def test_reader_function_without_readers_is_admins_only():
    assert reader_function_sql("c", "s", []).endswith("RETURN is_member('admins')")


def test_reader_identity_validation():
    with pytest.raises(ValueError):
        normalize_readers(["x') OR true --"])
