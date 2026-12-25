"""What reads and queries a large case gives the same answers as what it stands in for.

A long event log is decoded by several processes and written by column (services/ingest/blocks.py),
the rules that read the same events share a scan (services/store/sharedscan.py), a pivot reads the
table once and a story's records are chosen by id. Each is compared here with the plain way, on
generated logs (samples/synthetic/make_scale.py).
"""

from __future__ import annotations

import io
import json
import random
import re
import sys
import time
import uuid
import zipfile
from pathlib import Path

import pytest
import yaml
from django.test import Client

from services.ingest import blocks, isolation, package, staging
from services.ingest.blocks import BlockError, Decoder, read_block, worker_command
from services.parsers import evtx_parser
from services.store import queries, rules, sharedscan
from services.store.casestore import CaseStore, registry
from services.store.writers import EventWriter

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "samples" / "synthetic"))
from make_scale import write_file  # noqa: E402

HDR = {"HTTP_X_FORENSIC_CLIENT": "1"}
SETTINGS = {"internalIps": ["10.0.0.0/8"], "businessHours": {"start": 8, "end": 19, "tz": "Europe/Paris"}, "serviceAccounts": ["svc_backup"]}


@pytest.fixture(scope="module")
def log(tmp_path_factory) -> Path:
    """The log of one invented workstation with an intrusion in it."""
    out = tmp_path_factory.mktemp("scale")
    name, _ = write_file((out, 7, 3, 4_000, True))
    return out / name


@pytest.fixture(scope="module")
def filled(log, tmp_path_factory):
    """A case store of that log, written a row at a time."""
    store = CaseStore(tmp_path_factory.mktemp("cases"), str(uuid.uuid4()))
    writer = EventWriter(store, 1)
    for row in evtx_parser.iter_events(str(log), True, evtx_parser.Stats()):
        writer.add(row)
    writer.flush()
    yield store
    store.close()


# --- a log read by several processes --------------------------------------------------------------


def _rows(path: Path) -> tuple[list[dict], evtx_parser.Stats]:
    stats = evtx_parser.Stats()
    return list(evtx_parser.iter_events(str(path), True, stats, source_file=path.name)), stats


def _from_blocks(path: Path, workers: int = 2) -> tuple[list[dict], evtx_parser.Stats]:
    decoder, stats, out = Decoder(workers, worker_command(isolation._BOOT, isolation.BACKEND_DIR)), evtx_parser.Stats(), []
    try:
        for block in decoder.blocks(str(path), True, stats, path.name):
            got = read_block(json.loads(block.encode()))
            out += [{name: col[i] for name, col in got.columns.items() if col[i] is not None} for i in range(got.n)]
    finally:
        decoder.close()
    return out, stats


def _plain(row: dict) -> dict:
    """A row as it crosses from the parse process: no empty field, `data` as JSON."""
    row = {k: v for k, v in row.items() if v is not None}
    if isinstance(row.get("data"), str):
        row["data"] = json.loads(row["data"])
    return json.loads(json.dumps(row, default=str))


def test_a_log_read_by_several_processes_gives_the_rows_and_statistics_of_one(log, monkeypatch):
    monkeypatch.setattr(blocks, "SEGMENT_CHUNKS", 3)
    rows, stats = _rows(log)
    got, got_stats = _from_blocks(log)

    assert len(got) == len(rows) == 4_000
    assert [_plain(r) for r in got] == [_plain(r) for r in rows]
    # what a process's creation tells of its later records was joined across the segments
    assert got_stats.to_dict() == stats.to_dict()


def test_a_log_cut_short_gives_the_records_before_the_cut_either_way(log, tmp_path, monkeypatch):
    monkeypatch.setattr(blocks, "SEGMENT_CHUNKS", 3)
    whole = log.read_bytes()
    cut = tmp_path / "cut.evtx"
    cut.write_bytes(whole[: 4096 + 7 * 65_536 + 30_000])
    rows, stats = _rows(cut)
    got, got_stats = _from_blocks(cut)

    assert rows and [_plain(r) for r in got] == [_plain(r) for r in rows]
    assert got_stats.to_dict() == stats.to_dict()


def test_a_decoder_that_dies_is_an_error_and_not_a_short_log(log):
    decoder = Decoder(2, [sys.executable, "-c", "raise SystemExit(3)"])
    with pytest.raises(ValueError, match="ended unexpectedly"):
        list(decoder.blocks(str(log), True, evtx_parser.Stats(), "x.evtx"))
    assert decoder._workers == []


@pytest.mark.parametrize(
    "message",
    [
        {},
        {"n": -1, "block": {"cols": {}, "iocs": []}},
        {"n": 10**9, "block": {"cols": {}, "iocs": []}},
        {"n": 2, "block": {"cols": {"computer": ["a"]}, "iocs": []}},
        {"n": 2, "block": {"cols": {"computer": "ab"}, "iocs": []}},
        {"n": 2, "block": {"cols": {"computer": {"i": [2], "v": ["a"]}}, "iocs": []}},
        {"n": 2, "block": {"cols": {"computer": {"i": [0, 1], "v": ["a"]}}, "iocs": []}},
        {"n": 2, "block": {"cols": {}, "iocs": [1]}},
        {"n": 2, "block": {"cols": {}, "iocs": []}, "patch": {"parentImage": {"5": "x"}}},
        {"n": 2, "block": {"cols": {}, "iocs": []}, "patch": []},
    ],
)
def test_a_block_that_is_not_one_is_refused(message):
    with pytest.raises(BlockError):
        read_block(message)


def _ingest(c: Client, blob: bytes, name: str, kind: str) -> tuple[str, dict]:
    key = str(uuid.uuid4())
    upload = c.post("/api/upload/init", data=json.dumps({"name": name, "size": len(blob)}), content_type="application/json", **HDR).json()["uploadId"]
    assert c.generic("PUT", f"/api/upload/{upload}/chunk?offset=0", blob, content_type="application/octet-stream", **HDR).status_code == 200
    assert c.post(f"/api/upload/{upload}/complete", **HDR).status_code == 200
    body = {"uploadId": upload, "kind": kind, "evidence": {"id": 7, "name": name}, "options": {}}
    job_id = c.post(f"/api/store/{key}/ingest", data=json.dumps(body), content_type="application/json", **HDR).json()["jobId"]
    for _ in range(600):
        job = c.get(f"/api/jobs/{job_id}?case={key}", **HDR).json()
        if job["status"] in ("done", "error", "cancelled"):
            return key, job
        time.sleep(0.1)
    raise AssertionError(f"the job did not end: {job}")


@pytest.mark.parametrize("kind", ["evtx", "package"])
def test_a_case_holds_the_same_whether_one_process_read_its_log_or_several(kind, log, settings, tmp_path, monkeypatch):
    old = registry.root
    settings.CASES_DIR = tmp_path / "cases"
    registry.configure(settings.CASES_DIR)
    try:
        cases, taken = [], []
        blob = log.read_bytes()
        # past the length from which several processes read a log, by chunks no record is in
        blob += bytes(blocks.MIN_BYTES - len(blob) + 1)
        if kind == "package":
            held = io.BytesIO()
            with zipfile.ZipFile(held, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("logs/host.evtx", blob)
                # the padding of the first deflates to nothing, so what the archive may expand to needs another file
                z.writestr(zipfile.ZipInfo("notes.bin"), random.Random(1).randbytes(300_000))
            blob = held.getvalue()
        real = isolation.read_block
        monkeypatch.setattr(isolation, "read_block", lambda m: taken.append(1) or real(m))
        for workers in (1, 2):
            settings.FORENSIC_PARSE_WORKERS = workers
            key, job = _ingest(Client(), blob, "host.evtx" if kind == "evtx" else "host.zip", kind)
            assert job["status"] == "done", job
            assert bool(taken) == (workers > 1)
            cur = registry.get(key).cursor()
            cases.append(
                (
                    cur.execute("SELECT * EXCLUDE (id) FROM events ORDER BY id").fetchall(),
                    sorted(map(str, cur.execute('SELECT kind, value, count, "firstSeen", "lastSeen", list_sort(sources) FROM iocs').fetchall())),
                    job["result"]["stats"],
                )
            )
        assert len(cases[0][0]) == 4_000
        assert cases[0] == cases[1]
    finally:
        registry.close_all()
        if old:
            registry.configure(old)


# --- rules that share a scan ----------------------------------------------------------------------


def _library() -> list[dict]:
    out = []
    for path in sorted((ROOT / "rules" / "windows").glob("*.yaml")):
        out += [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(d, dict)]
    return out


def test_rules_that_share_a_scan_find_and_say_what_each_finds_alone(filled, monkeypatch):
    # small enough that the generated log is one whose distinct values are looked at first
    monkeypatch.setattr(sharedscan, "SIFT_ROWS", 100)
    monkeypatch.setattr(sharedscan, "SIFT_RULES", 4)
    monkeypatch.setattr(sharedscan, "SIFT_GAIN", 1)
    library = _library()
    sifted: list[int] = []
    sift = sharedscan.sift
    monkeypatch.setattr(sharedscan, "sift", lambda *a: sifted.append(len(none := sift(*a))) or none)
    together = rules.run_rules(filled, library, SETTINGS)
    assert together["findings"] and sum(sifted)

    monkeypatch.setattr(rules, "_shared_stages", lambda *a: {})
    alone = rules.run_rules(filled, library, SETTINGS)
    assert together == alone


def test_a_rule_the_engine_refuses_leaves_the_others_their_scan(filled):
    good = {"id": "invented-good", "title": "t", "severity": "low", "source": "events", "where": {"eventId": 4688}}
    bad = {"id": "invented-bad", "title": "t", "severity": "low", "source": "events", "where": {"eventId": 4688, "commandLine|re": "(unclosed"}}
    both = rules.run_rules(filled, [good, bad], SETTINGS)
    assert both["byRule"]["invented-good"] == rules.run_rules(filled, [good], SETTINGS)["byRule"]["invented-good"] > 0
    assert [e["ruleId"] for e in both["errors"]] == ["invented-bad"]


# --- a pivot, and a story's records ---------------------------------------------------------------


def test_a_pivot_counts_what_a_search_of_each_field_counts(filled):
    cur = filled.cursor()
    value = cur.execute('SELECT "targetUser" FROM events WHERE "targetUser" LIKE \'user%\' GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT 1').fetchone()[0]
    got = queries.pivot(filled, value.upper())["events"]

    assert got["count"] and got["fields"]["targetUser"]
    for field, n in got["fields"].items():
        assert n == cur.execute(f'SELECT count(*) FROM events WHERE contains(lower("{field}"), ?)', [value]).fetchone()[0], field
    where = " OR ".join(f"contains(lower(\"{f}\"), '{value}')" for f in [*got["fields"], "raw"])
    assert (got["count"], got["first"], got["last"]) == cur.execute(f"SELECT count(*), min(ts), max(ts) FROM events WHERE {where}").fetchone()
    assert sum(got["byEventId"].values()) <= got["count"]
    assert queries.pivot(filled, "no such value anywhere")["events"] == {"count": 0, "first": None, "last": None, "byEventId": {}, "fields": {}}


def test_a_story_build_sorts_ids_and_reads_no_whole_row_before_the_cap(filled, monkeypatch):
    """Whole rows held until a sort ended ran a case of a million events out of its store's memory."""
    from services.analysis import stories

    run = rules.run_rules(filled, _library(), SETTINGS)
    asked: list[str] = []
    cursor = filled.cursor

    class Spy:
        def __init__(self, con):
            self._con = con

        def execute(self, sql, *a):
            asked.append(sql)
            self._con.execute(sql, *a)
            return self

        def __getattr__(self, name):
            return getattr(self._con, name)

    monkeypatch.setattr(filled, "cursor", lambda: Spy(cursor()))
    built = stories.stories_for_store(filled, SETTINGS, run["findings"])
    assert built["stories"]
    sorts = [s for s in asked if "ASOF" in s]
    assert sorts and not any(re.search(r"SELECT (r\.)?\*", s) for s in sorts)
    # and the same case gives the same answer again
    assert stories.stories_for_store(filled, SETTINGS, run["findings"]) == built


# --- sizes ----------------------------------------------------------------------------------------


def test_an_archive_member_past_4_gib_is_read_where_the_staging_area_has_room(monkeypatch):
    gib = staging.GIB
    monkeypatch.setattr(staging, "capacity", lambda: (100 * gib, "a disk"))
    assert staging.member_ceiling() == 50 * gib
    budget = package.request_budget()
    assert budget["memberCap"] == 50 * gib and budget["totalCap"] == 256 * gib
    # a small area holds a package to what it was held to before
    monkeypatch.setattr(staging, "capacity", lambda: (4 * gib, "FORENSIC_TMP_MAX_GB is 4"))
    budget = package.request_budget()
    assert budget["memberCap"] == 2 * gib and budget["totalCap"] == 16 * gib
