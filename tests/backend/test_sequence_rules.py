"""The shipped sequence rules find the sequence they describe, with the rows of each step, and none of
its near misses (samples/synthetic/sequence_samples.py: invented hosts, accounts and addresses)."""

from __future__ import annotations

import sys
import uuid
from pathlib import Path

import pytest
import yaml

from services.store import rules as R
from services.store import sequences
from services.store.casestore import StoreRegistry
from services.store.writers import EventWriter

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "samples" / "synthetic"))

import sequence_samples as S  # noqa: E402

RULES = {
    d["id"]: d
    for p in sorted((ROOT / "rules").rglob("*.yaml"))
    if "community" not in p.parts
    for d in yaml.safe_load_all(p.read_text(encoding="utf-8"))
    if isinstance(d, dict) and "sequence" in d
}


@pytest.fixture
def run(tmp_path):
    reg = StoreRegistry()
    reg.configure(tmp_path / "cases")

    def go(rule_id: str, rows: list[dict]) -> list[dict]:
        store = reg.get(str(uuid.uuid4()))
        writer = EventWriter(store, 1)
        for i, row in enumerate(rows, 1):
            writer.add({**row, "id": i})
        writer.flush()
        return R.run_rule(store, RULES[rule_id], {})

    yield go
    reg.close_all()


def test_every_shipped_sequence_has_its_samples():
    assert set(S.SAMPLES) == set(RULES)


@pytest.mark.parametrize("rule_id", sorted(S.SAMPLES))
def test_a_shipped_sequence_is_found_with_the_rows_of_each_step(run, rule_id):
    match, _ = S.SAMPLES[rule_id]
    found = run(rule_id, match)
    assert len(found) == 1
    steps = found[0]["steps"]
    # every row of the sample belongs to one step, and the page lists them all
    assert sum(s["rows"] for s in steps) == len(match) == len(found[0]["refs"])
    named = [s["name"] for s in sequences.steps_of(RULES[rule_id])]
    assert [s["name"] for s in steps] == [n for n in named if n in {s["name"] for s in steps}]


@pytest.mark.parametrize(("rule_id", "i"), [(r, i) for r, (_, misses) in sorted(S.SAMPLES.items()) for i in range(len(misses))])
def test_a_near_miss_of_a_shipped_sequence_is_not_found(run, rule_id, i):
    assert run(rule_id, S.SAMPLES[rule_id][1][i]) == []


def test_each_shipped_sequence_finds_its_own_sample_only_among_all_of_them(run):
    rows = S.rows()
    for rule_id in S.SAMPLES:
        assert len(run(rule_id, rows)) == 1, rule_id
