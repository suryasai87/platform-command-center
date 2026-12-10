"""alert_suppressions (known automation): listed actors never raise audit-path alerts; admin grants always do."""
from __future__ import annotations

import datetime as dt

from backend.alerts import tuning

NOW = dt.datetime.now(dt.timezone.utc)
POL = {"alert_suppressions": {"actors": [
    {"actor": "0C1EA400-0000-4000-8000-0000000000C1", "reason": "Databricks clean-room automation"},
    {"actor": "etl@example.com", "reason": "nightly ETL", "change_kinds": ["GRANT"]},
]}, "alert_rules": {"rules": [{"rule_id": "R1", "title": "any grant", "severity": "high",
                               "when": {"change_kind": ["GRANT", "ADMIN_ADD"]}}]}}


class _Rel:
    """decide() must return before it ever consults relevance for a suppressed actor."""

    def group_relevant(self, *_a):  # pragma: no cover - must not be called for suppressed events
        raise AssertionError("relevance consulted for a suppressed event")

    def principal_known(self, *_a):  # pragma: no cover
        raise AssertionError("relevance consulted for a suppressed event")


def _ev(actor, kind="GRANT"):
    return {"actor": actor, "change_kind": kind, "status_code": 200, "event_time": NOW.isoformat(),
            "target_principal": "someone@example.com", "securable": "cat.sch.tbl", "securable_type": "TABLE",
            "privileges_added": '["MANAGE"]', "workspace_id": "1", "service_name": "unityCatalog", "is_sensitive": True}


def test_listed_actor_is_suppressed_case_insensitively_with_reason():
    why = tuning.suppressed_by(POL, _ev("0c1ea400-0000-4000-8000-0000000000c1"), "GRANT")
    assert why == "suppressed: known automation (Databricks clean-room automation)"
    hit, _event, _privs, reason = tuning.decide(_ev("0c1ea400-0000-4000-8000-0000000000c1"), policies=POL, rel=_Rel(),
                                                limit=NOW - dt.timedelta(hours=24))
    assert hit is None and reason.startswith("suppressed: known automation")


def test_change_kind_filter_and_unlisted_actor():
    assert tuning.suppressed_by(POL, _ev("etl@example.com"), "GRANT")
    assert tuning.suppressed_by(POL, _ev("etl@example.com", "ACL_CHANGE"), "ACL_CHANGE") is None
    assert tuning.suppressed_by(POL, _ev("other@example.com"), "GRANT") is None
    assert tuning.suppressed_by({}, _ev("other@example.com"), "GRANT") is None


def test_admin_grants_are_never_suppressed():
    assert tuning.suppressed_by(POL, _ev("0c1ea400-0000-4000-8000-0000000000c1", "ADMIN_ADD"), "ADMIN_ADD") is None
