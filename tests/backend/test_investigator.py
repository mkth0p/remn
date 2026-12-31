"""The investigator: verdicts by elimination, on invented evidence whose answer is known."""

import json
import random
import re
import sys
import uuid
from pathlib import Path

import pytest
from django.test import Client

from services.analysis import investigator as I
from services.analysis.investigator.evidence import COLLECT, RECORDERS, Evidence
from services.analysis.investigator.model import CONTRADICTS, FOR, OPEN, Matter, Question, Rival
from services.store.casestore import registry

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "samples" / "synthetic")]
import measure_investigator as measure  # noqa: E402
import rival_cases  # noqa: E402

HDR = {"HTTP_X_FORENSIC_CLIENT": "remn"}


def matter(*rivals: Rival) -> Matter:
    return Matter("m", "who", "?", None, None, 0, 0, list(rivals), [], [Question("q", "?", None, [], "ask")])


def rival(name: str, *results: str) -> Rival:
    r = Rival(name, name)
    for x in results:
        r.check(x, f"{name} {x}", [1])
    return r


def post(body) -> object:
    return Client().post("/api/investigation/investigate", json.dumps(body, default=str), content_type="application/json", **HDR)


# -- the verdict -------------------------------------------------------------
@pytest.mark.parametrize(
    ("rivals", "outcome", "survivor"),
    [
        ([rival("a", FOR), rival("b", CONTRADICTS)], "answered", "a"),
        ([rival("a"), rival("b", CONTRADICTS)], "unsettled", None),
        ([rival("a", OPEN), rival("b", CONTRADICTS)], "unsettled", None),
        ([rival("a", FOR), rival("b")], "unsettled", None),
        ([rival("a", FOR, CONTRADICTS), rival("b", CONTRADICTS)], "unsettled", None),
    ],
    ids=["one left and spoken for", "one left on nothing", "one left and unread", "two left", "all fell"],
)
def test_an_answer_is_the_only_explanation_left_and_a_record_speaks_for_it(rivals, outcome, survivor):
    m = matter(*rivals)
    assert m.settle()[:2] == (outcome, survivor)
    # what is answered asks nothing more
    assert bool(m.to_dict()["questions"]) == (outcome == "unsettled")


def test_a_check_set_aside_counts_for_nothing_and_stays_in_sight():
    m = matter(rival("a", FOR), rival("b", CONTRADICTS))
    m.set_aside({})
    cid = m.rival("b").checks[0]["id"]
    m.set_aside({cid: {"value": "aside", "note": "a drill"}})
    assert m.settle()[:2] == ("unsettled", None)
    assert m.to_dict()["rivals"][1]["checks"][0]["setAside"] == "a drill"


# -- the cases whose answer is known -----------------------------------------
@pytest.fixture(scope="module")
def measured():
    return measure.cases(1, 40)


def test_no_twin_is_answered_wrongly_and_the_truth_is_never_ruled_out(measured):
    whole, cut, _, bad = measured
    assert not bad
    assert whole["right"] > whole["not settled"]
    # with a log taken away it may stop knowing, not start being wrong
    assert not cut["wrong"] and cut["not settled"] > whole["not settled"]


def test_the_twins_get_different_answers_or_none(measured):
    per = measured[2]
    for name in ("spray: failed-logons", "stale_service: failed-logons", "typo: failed-logons", "document: who", "update: who", "web: start"):
        assert per[name]["right"] == 1, name
    # the same commands typed by a colleague and by an intruder: only a person can tell
    assert per["admin_looks: who"]["not settled"] == per["intruder_looks: who"]["not settled"] == 1


def one_case(name: str) -> tuple[rival_cases.Case, list[dict]]:
    (case,) = [c for c in rival_cases.cases(range(3, 4)) if c.name.rsplit("-", 1)[0] == name]
    for n, r in enumerate(case.rows, 1):
        r.update(id=n, caseId=1, evidenceId=1)
    return case, measure.rules_of(case.rows)


def test_every_sentence_rests_on_a_record_a_log_or_an_open_question():
    for name in ("document", "spray", "monday", "admin_looks", "update", "rdp"):
        case, findings = one_case(name)
        ids = {r["id"] for r in case.rows}
        for m in I.investigate(case.rows, case.mails, findings, case.settings, measures=measure.measured())["matters"]:
            asked = {q["id"] for q in m["questions"]}
            for c in (c for r in m["rivals"] for c in r["checks"]):
                assert set(c["refs"]) <= ids
                assert c["refs"] or c["covers"] or c["question"] in asked, c["text"]
                assert re.search(r"[.?]$", c["text"]), c["text"]


@pytest.mark.parametrize("sent", [-3, 3])
def test_a_file_a_browser_saved_is_traced_to_the_mail_that_carried_it(sent):
    """The first sign is the file being written: its own name is looked for in the mails, and only in those sent before."""
    h = rival_cases.Host(random.Random(1), "WS7.corp.example")
    h.day()
    edge = "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"
    h.sysmon(0, 11, Image=edge, TargetFilename="C:\\Users\\emma\\Downloads\\Parcel_22.pdf.exe", User=h.user)
    for n, r in enumerate(h.rows, 1):
        r.update(id=n, caseId=1, evidenceId=1)
    mails = [{"id": 1, "date": h.at(sent), "fromAddr": "parcels@delivery.example", "attachments": [{"name": "Parcel_22.pdf.exe"}]}]
    out = I.investigate(h.rows, mails, measure.rules_of(h.rows), {}, measures=measure.measured())
    (start,) = [m for m in out["matters"] if m["kind"] == "start"]
    said = {r["id"]: " ".join(c["text"] for c in r["checks"]) for r in start["rivals"]}
    carried = "Parcel_22.pdf.exe, from parcels@delivery.example" in said["mail"]
    assert carried is (sent < 0)
    assert ("No mail in the case carries" in said["mail"]) is (sent > 0)


def test_an_answer_from_the_analyst_settles_what_the_logs_cannot():
    case, findings = one_case("admin_looks")

    def ask(answers):
        got = I.investigate(case.rows, [], findings, case.settings, measures=measure.measured(), answers=answers)
        return next(m for m in got["matters"] if m["kind"] == "who")

    before = ask({})
    (q,) = [q for q in before["questions"] if q["reason"] == "ask"]
    assert before["survivor"] is None
    yes = ask({q["id"]: {"value": "yes", "note": "change 4411"}})
    assert yes["id"] == before["id"] and yes["survivor"] == "staff"
    assert any("change 4411" in c["text"] for r in yes["rivals"] for c in r["checks"])
    assert ask({q["id"]: {"value": "no"}})["survivor"] == "intruder"


def test_only_the_records_of_the_story_are_explained():
    case, findings = one_case("spray")
    assert I.investigate(case.rows, [], findings, {}, scope=[])["matters"] == []
    assert I.investigate(case.rows, [], findings, {})["matters"]


def test_a_finding_marked_false_positive_raises_nothing():
    case, findings = one_case("document")
    kinds = lambda fs: {m["kind"] for m in I.investigate(case.rows, case.mails, fs, {})["matters"]}  # noqa: E731
    assert "who" in kinds(findings)
    assert "who" not in kinds([{**f, "status": "false_positive"} for f in findings])


# -- what was being recorded -------------------------------------------------
def test_absence_is_only_read_from_a_log_that_was_recording():
    rng = random.Random(1)
    h = rival_cases.Host(rng, "WS-1")
    h.day()
    for n, r in enumerate(h.rows, 1):
        r["id"] = n
    lo, hi = min(r["ts"] for r in h.rows), max(r["ts"] for r in h.rows)
    ev = Evidence(h.rows, [], [], {})
    key = ev.host(h.rows[0])
    assert ev.recorded("logons", key, lo, hi)[0] == "yes"
    assert ev.recorded("logons", key, lo - 86_400_000, hi)[0] == "outside"
    assert ev.recorded("tasks", key, lo, hi)[0] in ("not-recorded", "absent")
    assert ev.recorded("logons", "elsewhere", lo, hi)[0] == "absent"


def test_the_logs_it_names_are_those_of_the_coverage_page():
    text = (ROOT / "frontend" / "src" / "data" / "coverage" / "registry.ts").read_text()
    sources, aspects = text.split("export const ASPECTS", 1)
    known = set(re.findall(r"\bid: '([^']+)'", sources)) | set(re.findall(r"\bsnapshot\(\s*'([^']+)'", sources))
    asked = set(re.findall(r"\bid: '([^']+)'", aspects))
    assert set(COLLECT) <= asked and set(RECORDERS) <= asked
    assert {s for ids in COLLECT.values() for s in ids} | {s for r in RECORDERS.values() for s, _, _ in r} <= known


# -- the route ---------------------------------------------------------------
def test_a_server_case_and_a_posted_case_agree():
    case, findings = one_case("document")
    key = str(uuid.uuid4())
    store = registry.get(key)
    try:
        store.insert_rows("events", json.loads(json.dumps(case.rows, default=str)))
        by_store, posted = post({"storeKey": key, "findings": findings}), post({"events": case.rows, "findings": findings})
        assert by_store.status_code == posted.status_code == 200
        verdicts = [{(m["kind"], m["host"], m["survivor"]) for m in r.json()["matters"]} for r in (by_store, posted)]
        assert verdicts[0] == verdicts[1] and ("who", posted.json()["matters"][0]["host"], "intruder") in verdicts[0]
    finally:
        registry.delete(key)


def test_the_route_refuses_what_it_cannot_read():
    for body in ([], {"events": {}}, {"events": [1]}, {"settings": [1]}, {"answers": {"q": "yes"}}, {"scope": ["1"]}, {"scope": 1}):
        assert post(body).status_code == 400, body
    assert post({"storeKey": str(uuid.uuid4())}).status_code == 404


def test_nothing_in_the_case_gives_nothing_to_explain():
    got = post({}).json()
    assert got["matters"] == [] and got["questions"] == []
