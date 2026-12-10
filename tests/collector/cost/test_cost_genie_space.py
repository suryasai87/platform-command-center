import json

from setup import genie_space as g


def test_serialized_space_only_existing_tables_sorted_ids_and_questions():
    existing = ["optimization_recs", "cost_daily", "cost_forecast"]
    space, questions = g.build_serialized_space("cat", "sch", existing)
    assert space["version"] == 2
    ids = [t["identifier"] for t in space["data_sources"]["tables"]]
    assert ids == sorted(ids) == ["cat.sch.cost_daily", "cat.sch.cost_forecast", "cat.sch.optimization_recs"]
    # only questions answerable from existing tables
    for q in questions:
        need = dict(g.SAMPLE_QUESTIONS)[q]
        assert need <= set(existing)
    assert any("month-end" in q for q in questions)
    assert not any("risk findings" in q for q in questions)
    qids = [q["id"] for q in space["config"]["sample_questions"]]
    assert qids == sorted(qids) and all(len(i) == 32 for i in qids)
    # one instruction item, one line per rule
    items = space["instructions"]["text_instructions"]
    assert len(items) == 1 and len(items[0]["content"]) == len(g.INSTRUCTIONS)
    text = "".join(items[0]["content"])
    assert "billed = effective_cost" in text and "NULL means unknown" in text and "read-only" in text
    json.dumps(space)  # serialisable


def test_full_estate_has_8_to_12_questions_and_stable_ids():
    space, questions = g.build_serialized_space("c", "s", list(g.TABLES))
    assert 8 <= len(questions) <= 12
    again, _ = g.build_serialized_space("c", "s", list(g.TABLES))
    assert space == again
