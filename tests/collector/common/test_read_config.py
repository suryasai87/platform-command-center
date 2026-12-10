"""read_config: parameter ∪ pcc.monitored_workspace resolution (no network)."""
import importlib

import pytest

read_config = importlib.import_module("collector.common.read_config")


def test_self_and_lakebase_union_keeps_order():
    assert read_config.resolve("self", ["42", "1602", "7"], "1602") == ["1602", "42", "7"]


def test_invalid_lakebase_rows_ignored(capsys):
    assert read_config.resolve("self,9", ["abc", "9"], "1") == ["1", "9"]
    assert "ignoring invalid workspace id 'abc'" in capsys.readouterr().out


def test_invalid_parameter_fails_loudly():
    with pytest.raises(ValueError):
        read_config.resolve("self,x1", [], "1")


def test_task_value_key_is_the_one_jobs_yml_reads():
    import os
    jobs = open(os.path.join(os.path.dirname(__file__), "..", "..", "..", "resources", "jobs.yml")).read()
    assert "{{tasks.read_config.values.%s}}" % read_config.TASK_VALUE_KEY in jobs
