"""What a case's rows cover, over the server store: services/store/coverage.py and its route."""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

import pytest

from services.store.casestore import StoreRegistry
from services.store.coverage import MAX_RUNS, coverage, merge_runs
from services.store.writers import EventWriter

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests" / "fixtures" / "parity" / "coverage.json"
HOUR = 3_600_000
T0 = 1788300000000
ASK = {"sources": ["Security", "System"], "audited": ["Security"], "operations": ["MailItemsAccessed"], "accounts": []}


@pytest.fixture
def store(tmp_path):
    reg = StoreRegistry()
    reg.configure(tmp_path / "cases")
    yield reg.get(str(uuid.uuid4()))
    reg.close_all()


def fill(store, rows):
    w = EventWriter(store, 1)
    for r in rows:
        w.add(dict(r))
    w.flush()


def test_the_store_says_what_the_browser_is_held_to(store):
    """The browser store's test reads the same file: a change here that is not made there fails one of them."""
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    fill(store, [{k: v for k, v in r.items() if k != "id"} for r in fixture["rows"]])
    assert json.loads(json.dumps(coverage(store, **fixture["request"]), default=str)) == fixture["own"]


def test_the_fixture_is_the_one_the_tool_writes():
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import parity_fixture
    finally:
        sys.path.pop(0)
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert parity_fixture.COVERAGE_REQUEST == fixture["request"]
    assert [{k: v for k, v in r.items() if k != "id"} for r in fixture["rows"]] == json.loads(json.dumps(parity_fixture.coverage_rows()))


def test_an_empty_case_covers_nothing(store):
    assert coverage(store, [], [], [], []) == {
        "logs": [],
        "hosts": [],
        "events": [],
        "marks": [],
        "accounts": [],
        "accountsTotal": 0,
        "truncated": False,
    }


def test_a_break_of_six_hours_ends_a_run(store):
    sec = {"eventId": 4624, "channel": "Security", "computer": "WS01.corp.local"}
    fill(store, [{**sec, "ts": T0 + h * HOUR} for h in (0, 5, 10.9, 17, 18)])
    [log] = coverage(store, **ASK)["logs"]
    assert log["host"] == "ws01" and log["count"] == 5
    assert log["runs"] == [[T0, T0 + int(10.9 * HOUR), 3], [T0 + 17 * HOUR, T0 + 18 * HOUR, 2]]


def test_a_log_keeps_its_longest_silences():
    runs = [[i * 10, i * 10 + 1, 1] for i in range(MAX_RUNS + 50)]
    runs.append([1_000_000, 1_000_001, 1])
    kept = merge_runs(runs)
    assert len(kept) == MAX_RUNS and kept[-1] == [1_000_000, 1_000_001, 1]
    assert sum(r[2] for r in kept) == len(runs)


def test_the_route_answers_and_refuses_what_is_no_list_of_names(tmp_path):
    from django.test import Client

    from services.store.casestore import registry

    old = registry.root
    registry.configure(tmp_path / "http")
    try:
        st = registry.get(str(uuid.uuid4()))
        fill(st, [{"eventId": 4624, "channel": "Security", "computer": "WS01", "ts": T0}])

        def post(body):
            return Client().post(f"/api/store/{st.key}/coverage", data=body, content_type="application/json", HTTP_X_FORENSIC_CLIENT="1")

        r = post(ASK)
        assert r.status_code == 200 and r.json()["hosts"] == [{"host": "ws01", "name": "WS01", "runs": [[T0, T0, 1]]}]
        assert post({**ASK, "sources": "Security"}).status_code == 400
        assert post({**ASK, "accounts": [1]}).status_code == 400
        assert post({**ASK, "operations": ["x"] * 501}).status_code == 400
    finally:
        registry.configure(old)
