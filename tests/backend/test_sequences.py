"""Rules with `sequence:` (services/store/sequences.py): what is matched, what is not, the rows cited
for each step, and the shapes refused. The random check compares the matcher with a search of every
combination of rows. The browser engine is held to the same findings by the parity fixture
(tools/parity_fixture.py sequence_case)."""

from __future__ import annotations

import itertools
import random
import uuid

import pytest

from services.store import rules as R
from services.store import sequences as S
from services.store.casestore import StoreRegistry
from services.store.writers import EventWriter

T0 = 1788300000000


@pytest.fixture
def store(tmp_path):
    reg = StoreRegistry()
    reg.configure(tmp_path / "cases")
    yield reg.get(str(uuid.uuid4()))
    reg.close_all()


def rule(steps: list[dict], **seq) -> dict:
    return {"id": "t", "title": "t", "severity": "high", "source": "events", "sequence": {"by": ["computer"], "within": "10m", "steps": steps, **seq}}


def step(event_id: int, **more) -> dict:
    return {"name": f"step {event_id}", "where": {"eventId": event_id}, **more}


def ev(event_id: int, second: int | None, computer: str = "WS01", **more) -> dict:
    return {"eventId": event_id, "computer": computer, "ts": None if second is None else T0 + second * 1000, **more}


def run(store, r: dict, rows: list[dict], notes: dict | None = None) -> list[dict]:
    w = EventWriter(store, 1)
    for i, row in enumerate(rows, 1):
        w.add({**row, "id": i})
    w.flush()
    return R.run_rule(store, r, {}, notes)


ABC = [step(1), step(2), step(3)]


def test_steps_in_order_are_one_finding_that_cites_the_rows_of_each_step(store):
    found = run(store, rule(ABC), [ev(1, 0), ev(9, 5), ev(2, 10), ev(3, 20)])
    assert [(f["refs"], f["count"], f["ts"], f["tsEnd"]) for f in found] == [([1, 3, 4], 3, T0, T0 + 20000)]
    assert found[0]["steps"] == [
        {"name": "step 1", "rows": 1, "ts": T0},
        {"name": "step 2", "rows": 1, "ts": T0 + 10000},
        {"name": "step 3", "rows": 1, "ts": T0 + 20000},
    ]
    assert found[0]["entities"] == {"computer": "WS01"}


@pytest.mark.parametrize(
    "rows",
    [
        pytest.param([ev(3, 0), ev(2, 10), ev(1, 20)], id="another order"),
        pytest.param([ev(1, 0), ev(2, 10), ev(3, 601)], id="past the window"),
        pytest.param([ev(1, 0), ev(2, 10, "WS02"), ev(3, 20)], id="another host"),
        pytest.param([ev(1, 0), ev(3, 20)], id="a step missing"),
        pytest.param([ev(1, 0), ev(2, None), ev(3, 20)], id="a row without a time"),
        pytest.param([ev(1, 0, ""), ev(2, 10, ""), ev(3, 20, "")], id="no value to join on"),
    ],
)
def test_no_finding(store, rows):
    assert run(store, rule(ABC), rows) == []


def test_rows_of_the_same_second_may_follow_each_other_either_way(store):
    # the audit log of Microsoft 365 writes whole seconds, in no order within one
    assert len(run(store, rule(ABC), [ev(3, 0), ev(2, 0), ev(1, 0)])) == 1


def test_one_row_is_not_two_steps(store):
    twice = rule([{"name": "a", "where": {"eventId": 1}}, {"name": "b", "where": {"eventId|in": [1, 2]}}])
    assert run(store, twice, [ev(1, 0)]) == []


def test_two_rows_that_meet_both_steps_are_a_sequence(store):
    twice = rule([{"name": "a", "where": {"eventId": 1}}, {"name": "b", "where": {"eventId|in": [1, 2]}}])
    assert [f["refs"] for f in run(store, twice, [ev(1, 0), ev(1, 5)])] == [[1, 2]]


def test_an_old_first_step_does_not_hide_a_recent_one(store):
    found = run(store, rule(ABC), [ev(1, 0), ev(1, 500), ev(2, 550), ev(3, 700)])
    assert [f["refs"] for f in found] == [[2, 3, 4]]


def test_matches_close_in_time_are_one_finding_and_distant_ones_are_two(store):
    rows = [ev(1, 0), ev(2, 10), ev(3, 20), ev(3, 30), ev(1, 5000), ev(2, 5010), ev(3, 5020)]
    found = run(store, rule(ABC), rows)
    assert [(f["refs"], [s["rows"] for s in f["steps"]]) for f in found] == [([1, 2, 3, 4], [1, 1, 2]), ([5, 6, 7], [1, 1, 1])]
    assert len({f["key"] for f in found}) == 2


def test_a_counted_step_needs_its_rows_within_its_window_and_before_the_next_step(store):
    r = rule([step(1, count=3, window="1m"), step(2)])
    assert run(store, r, [ev(1, 0), ev(1, 10), ev(2, 15), ev(1, 20)]) == []


def test_a_counted_step_cites_the_rows_that_reach_the_count(store):
    r = rule([step(1, count=3, window="1m"), step(2)])
    assert [f["refs"] for f in run(store, r, [ev(1, 0), ev(1, 100), ev(1, 110), ev(1, 120), ev(2, 125)])] == [[2, 3, 4, 5]]


def test_a_distinct_count_counts_values_without_regard_to_case(store):
    r = rule([step(1, count=2, distinct="serviceName"), step(2)])
    assert run(store, r, [ev(1, 0, serviceName="a"), ev(1, 1, serviceName="A"), ev(1, 2), ev(2, 5)]) == []


def test_a_link_compares_a_field_of_one_step_with_another_field_of_the_next(store):
    r = rule([step(1), step(2, link=["targetFilename=image"])], by=[])
    rows = [
        ev(1, 0, "A", targetFilename="C:\\x.exe"),
        ev(1, 1, "B", targetFilename="C:\\y.exe"),
        ev(2, 5, "A", image="c:\\X.EXE"),
        ev(2, 6, "A", image="c:\\z.exe"),
        ev(2, 7, "A"),
    ]
    assert [f["refs"] for f in run(store, r, rows)] == [[1, 3]]


def test_by_can_name_another_field_in_a_step(store):
    r = rule([step(1), step(2, by=["subjectUser"])], by=["targetUser"])
    found = run(store, r, [ev(1, 0, targetUser="Amy"), ev(2, 5, subjectUser="amy"), ev(2, 6, subjectUser="bob")])
    assert [(f["refs"], f["entities"]) for f in found] == [([1, 2], {"targetUser": "Amy"})]


def test_the_time_since_the_step_before_is_held_to_its_own_limit(store):
    r = rule([step(1), step(2, within="5s")])
    assert [f["refs"] for f in run(store, r, [ev(1, 0), ev(2, 6), ev(1, 100), ev(2, 104)])] == [[3, 4]]


def test_some_of_the_steps_in_any_order(store):
    r = rule(ABC, ordered=False, min_steps=2, within="1m")
    found = run(store, r, [ev(3, 0), ev(3, 1), ev(1, 5), ev(2, 500)])
    assert [(f["refs"], [s["name"] for s in f["steps"]]) for f in found] == [([3, 2], ["step 1", "step 3"])]


def test_the_rule_where_and_exclude_hold_for_every_step(store):
    r = {**rule(ABC), "where": {"provider": "p"}, "exclude": {"targetUser": "x"}}
    ok = {"provider": "p"}
    assert run(store, r, [ev(1, 0, **ok), ev(2, 1), ev(2, 2, targetUser="x", **ok), ev(3, 3, **ok)]) == []


def test_a_run_past_the_cap_says_how_many_it_left_out(store):
    notes: dict = {}
    rows = [ev(e, s, f"H{h}") for h in range(5) for s, e in enumerate((1, 2, 3))]
    assert len(run(store, {**rule(ABC), "max_findings": 2}, rows, notes)) == 2
    assert notes["dropped"] == 3 and "3 of 5 findings left out" in notes["truncated"]


def test_a_sequence_is_not_applicable_when_a_step_it_needs_cannot_be_in_the_evidence():
    assert R.rule_not_applicable(rule(ABC), {1, 2}, set()) == "no event id 3 in this evidence"
    assert R.rule_not_applicable(rule(ABC), {1, 2, 3}, set()) is None
    assert R.rule_not_applicable(rule(ABC, ordered=False, min_steps=2), {1, 2}, set()) is None


def test_a_sequence_that_finds_nothing_says_which_step_no_row_meets(store):
    run(store, rule(ABC), [ev(1, 0), ev(2, 5)])
    d = R.diagnose_zero(store, rule(ABC), {})
    assert (d["reason"], d["detail"]) == ("no_selector_match", "no row for: step 3")


@pytest.mark.parametrize(
    "bad, says",
    [
        ({**rule(ABC), "group_by": ["computer"]}, "cannot be combined with group_by"),
        ({**rule(ABC), "sequence": ["x"]}, "must be a mapping"),
        (rule(ABC, within="soon"), "needs within"),
        (rule(ABC[:1]), "at least two steps"),
        (rule(ABC, min_steps=2), "ordered: false"),
        (rule(ABC, ordered=False, min_steps=4), "ordered: false"),
        (rule(ABC, by=[]), "needs a link"),
        (rule([step(1), step(1)]), "a name of its own"),
        (rule([step(1), {"name": "b"}]), "needs a where"),
        (rule([step(1, link=["a"]), step(2)]), "after the first"),
        (rule([step(1), step(2, by=["a", "b"])]), "one field for each"),
        (rule([step(1), step(2, distinct="a")]), "need a count"),
        (rule([step(1), step(2, count=0)]), "whole number"),
        (rule([step(1), step(2, then={})]), "unknown key in step 2: then"),
        (rule(ABC, order=1), "unknown key in sequence: order"),
    ],
)
def test_a_sequence_written_wrong_is_refused_with_the_reason(store, bad, says):
    assert says in (R.rule_problem(bad) or "")
    with pytest.raises(R.FilterError):
        R.run_rule(store, bad, {})


def test_the_matcher_finds_a_group_exactly_when_some_combination_of_its_rows_fits():
    rng = random.Random(3)
    hits = 0
    for _ in range(3000):
        r = rule(
            [step(1), step(2, **({"within": "4s"} if rng.random() < 0.5 else {})), step(3, **({"link": ["a"]} if rng.random() < 0.5 else {}))], within="8s"
        )
        assert R.rule_problem(r) is None
        gap, linked = r["sequence"]["steps"][1].get("within"), bool(r["sequence"]["steps"][2].get("link"))
        # rows tied in time, or rows that meet two steps; with both, a chain may take the row a later
        # step needs, which the matcher says it does not undo
        tied = rng.random() < 0.5
        n = rng.randint(3, 9)
        times = [rng.randint(0, 14) for _ in range(n)] if tied else rng.sample(range(15), n)
        rows = []
        for rid, second in enumerate(times):
            t, value = second * 1000, rng.choice(["x", "y"])
            rows += [
                S.Row(rid, t, s, value if s == 2 and linked else None, value if s == 1 and linked else None, None)
                for s in rng.sample(range(3), 1 if tied else rng.choice([1, 1, 2]))
            ]
        rows.sort(key=lambda x: (x.ts, x.step, x.id))
        by_step = [[x for x in rows if x.step == s] for s in range(3)]
        fits = any(
            a.ts <= b.ts <= c.ts
            and c.ts - a.ts <= 8000
            and len({a.id, b.id, c.id}) == 3
            and (not gap or b.ts - a.ts <= 4000)
            and (not linked or b.out == c.into)
            for a, b, c in itertools.product(*by_step)
        )
        found = S.matches(rows, S.plan(r, R.parse_duration))
        assert bool(found) == fits, rows
        hits += fits
    assert 300 < hits < 2700
