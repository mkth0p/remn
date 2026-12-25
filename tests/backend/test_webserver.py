"""What a web server's process did, tied to the requests of its log: the synthetic break-in read
through the parsers and a case store, then the rules of a tie one by one on plain rows."""

from __future__ import annotations

import json
import re
import sys
import uuid
from pathlib import Path

import pytest
import yaml

from services.analysis import webserver as W
from services.ingest.package import PackageSource
from services.parsers.mail.common import ParseContext
from services.store.casestore import StoreRegistry, registry
from services.store.rules import run_rules
from services.store.writers import EventWriter

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "samples" / "synthetic"))

import make_webserver as M  # noqa: E402

RULES = [d for d in yaml.safe_load_all((ROOT / "rules" / "collection" / "web-server.yaml").read_text(encoding="utf-8")) if d]


def fill(store, rows):
    writer = EventWriter(store, 1)
    for i, r in enumerate(rows, 1):
        writer.add({**r, "id": i})
    writer.flush()
    return store


def lab_rows(lab, tmp_path):
    return [r for r in PackageSource("web.zip", None, lab.package(), str(tmp_path), ParseContext(analyze_attachments=False)) if r.get("type") == "event"]


def store_of(tmp_path, rows):
    reg = StoreRegistry()
    reg.configure(tmp_path / f"cases-{uuid.uuid4()}")
    return fill(reg.get(str(uuid.uuid4())), rows)


def names(top, asked) -> bool:
    return (
        top["client"] == asked["client"]
        and top["method"] == asked["method"]
        and top["url"].startswith(asked["stem"])
        and top["ts"] == asked["end"] // 1000 * 1000
    )


# --- the break-in ------------------------------------------------------------------------------
@pytest.mark.parametrize("timed", [True, False])
def test_the_break_in_is_tied_and_no_sure_tie_is_wrong(tmp_path, timed):
    lab = M.Lab(seed=3, timed=timed)
    store = store_of(tmp_path, lab_rows(lab, tmp_path))
    found = run_rules(store, RULES, {})["findings"]
    out = W.build_for_store(store, found, {})
    actions = {a["ts"]: a for a in out["actions"]}
    for t in lab.truth:
        a = actions[t["ts"]]
        assert a["requests"], t["class"]
        if a["confidence"] in ("strong", "medium"):
            assert names(a["requests"][0], t["request"]), (t["class"], a["verdict"])
        if t["class"] == "command in the address":
            assert a["confidence"] == "strong", a["verdict"]
        if t["class"] == "command in the body" and timed:
            assert a["confidence"] == "medium", a["verdict"]
    [file] = out["files"]
    assert file["path"].endswith("logo.aspx") and file["byServer"] and file["missingBefore"] == 1
    assert file["asked"] == file["answered"] == 17 and file["clients"] == [M.ATTACKER]
    assert out["pages"][0]["page"] == M.SHELL
    said = {limit["kind"] for limit in out["limits"]}
    assert "body" in said and ("duration" in said) is (not timed)


def test_a_build_over_posted_rows_agrees_with_the_store(client, tmp_path):
    rows = [{**r, "id": i} for i, r in enumerate(lab_rows(M.Lab(seed=5, per_minute=10), tmp_path), 1)]
    store = store_of(tmp_path, rows)
    stats = W.store_stats(store.cursor())
    posted = client.post(
        "/api/webserver/build", json.dumps({"events": rows, "stats": stats}, default=str), content_type="application/json", HTTP_X_FORENSIC_CLIENT="remn"
    )
    assert posted.status_code == 200, posted.content
    ours = W.build_for_store(store, [], {})
    key = [(a["id"], a["confidence"], [r["id"] for r in a["requests"]]) for a in ours["actions"]]
    assert [(a["id"], a["confidence"], [r["id"] for r in a["requests"]]) for a in posted.json()["actions"]] == key


def test_the_api_reads_a_server_case_and_refuses_what_it_cannot_read(client, tmp_path):
    key = str(uuid.uuid4())
    fill(registry.get(key), lab_rows(M.Lab(seed=2, per_minute=5), tmp_path))
    try:
        got = client.post("/api/webserver/build", json.dumps({"storeKey": key, "findings": []}), content_type="application/json", HTTP_X_FORENSIC_CLIENT="remn")
        assert got.status_code == 200 and got.json()["stats"]["strong"] == 8
    finally:
        registry.delete(key)
    for body, code in (("[]", 400), ('{"events": 3}', 400), ('{"findings": [1]}', 400), (json.dumps({"storeKey": str(uuid.uuid4())}), 404)):
        assert client.post("/api/webserver/build", body, content_type="application/json", HTTP_X_FORENSIC_CLIENT="remn").status_code == code, body


# --- one tie at a time -------------------------------------------------------------------------
T = 1_796_896_800_000


def ask(i, at, url="/a.aspx", client="198.51.100.7", method="GET", took: int | None = 100, status="200", **data):
    path = url.partition("?")[0]
    script = path if re.search(r"\.(aspx|php)$", path) else None
    return {
        "id": i, "artifactType": "iis", "ts": at, "computer": "WEB1", "operation": method, "url": url, "path": path, "query": url.partition("?")[2], "status": status, "ipAddress": client,
        "data": {"decodedUrl": W.unquote_plus(url), "timeIs": "end", **({"script": script} if script else {}), **({"durationMs": took} if took is not None else {}), **data},
    }  # fmt: skip


def guid(n: int) -> str:
    return f"{{5770385F-0000-0000-0000-{n:012X}}}"


def ran(i, at, command, image=r"C:\Windows\System32\cmd.exe", parent=M.W3WP, **over):
    row = {"id": i, "eventId": 1, "provider": "Microsoft-Windows-Sysmon", "ts": at, "computer": "WEB1", "image": image, "commandLine": command}
    return {**row, "parentImage": parent, "processGuid": guid(i), "parentProcessGuid": guid(0), **over}


def one(*rows, **kw):
    out = W.build(rows, **kw)
    assert len(out["actions"]) == 1, [a["title"] for a in out["actions"]]
    return out["actions"][0]


def test_the_only_request_in_progress_is_likely_and_two_are_not_settled():
    assert one(ask(1, T + 100), ran(9, T + 50, "cmd /c dir"))["confidence"] == "medium"
    two = one(ask(1, T + 100), ask(2, T + 100, "/b.aspx"), ran(9, T + 50, "cmd /c dir"))
    assert two["confidence"] == "weak" and "do not say which" in two["verdict"]


def test_a_command_in_base64_ties_and_a_short_common_word_does_not():
    import base64

    code = base64.b64encode(b"net user backup /add").decode().rstrip("=")
    noise = ask(2, T + 100, "/b.aspx")
    assert one(ask(1, T + 100, f"/a.aspx?z={code}"), noise, ran(9, T + 50, "cmd.exe /c net user backup /add"))["confidence"] == "strong"
    assert one(ask(1, T + 100, "/a.aspx?z=net"), noise, ran(9, T + 50, "cmd.exe /c net user backup /add"))["confidence"] == "weak"


def test_a_long_request_is_still_in_progress_and_an_ended_one_is_not():
    assert one(ask(1, T + 90_000, took=100_000), ran(9, T, "cmd /c dir"))["requests"][0]["id"] == "event:1"
    ended = one(ask(1, T - 60_000), ran(9, T, "cmd /c dir"))
    assert not ended["requests"] and ended["confidence"] == "none"


def test_a_request_for_the_file_is_not_what_wrote_it():
    wrote = {
        "id": 9,
        "eventId": 11,
        "provider": "Microsoft-Windows-Sysmon",
        "ts": T,
        "computer": "WEB1",
        "image": M.W3WP,
        "targetFilename": r"C:\inetpub\wwwroot\up\x.aspx",
    }
    a = one(ask(1, T + 5_000, "/up/x.aspx", took=None), ask(2, T + 300, "/save.aspx", method="POST", took=None), wrote)
    assert a["requests"][0]["id"] == "event:2" and a["confidence"] != "strong"
    put = one(ask(1, T + 100, "/up/x.aspx", method="PUT"), wrote)
    assert put["confidence"] == "strong"


def test_what_the_child_programs_did_belongs_to_the_action():
    child = ran(10, T + 60, "whoami", r"C:\Windows\System32\whoami.exe", r"C:\Windows\System32\cmd.exe", parentProcessGuid=guid(9))
    reached = {"id": 11, "eventId": 3, "provider": "Microsoft-Windows-Sysmon", "ts": T + 90, "computer": "WEB1", "image": r"C:\Windows\System32\whoami.exe", "processGuid": guid(10), "destinationIp": "203.0.113.9", "destinationPort": 443, "initiated": "true"}  # fmt: skip
    a = one(ask(1, T + 100), ran(9, T + 50, "cmd /c whoami"), child, reached)
    assert [t["kind"] for t in a["then"]] == ["process", "connection"]


def test_a_log_of_another_host_ties_to_nothing():
    a = one({**ask(1, T + 100), "computer": "WEB2"}, ran(9, T + 50, "cmd /c dir"))
    assert not a["requests"] and "No web log" in a["verdict"]


def test_a_compilation_is_said_to_be_the_server_s_own_work():
    assert "compiled" in one(ask(1, T + 100), ran(9, T + 50, "csc.exe /t:library", r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"))["routine"]


def test_hours_without_a_request_are_named_only_in_a_log_that_is_never_quiet():
    busy = [h for h in range(200) if not 90 <= h < 97]
    assert W.silences(busy) == [(90, 97)]
    assert W.silences([h for h in range(200) if h % 24 < 10]) == []


# --- the page's own copy -----------------------------------------------------------------------
def test_the_page_selects_by_the_same_lists_and_limits():
    ts = (ROOT / "frontend/src/data/webserver.ts").read_text(encoding="utf-8")

    def listed(name):
        block = ts.split(f"export const {name} = ")[1].split("]")[0]
        return [s.replace("\\\\", "\\") for s in re.findall(r"'([^']+)'", block)]

    assert listed("WORKERS") == list(W.WORKERS)
    assert listed("SCRIPT_EXT") == list(W.SCRIPT_EXT)
    assert listed("WEB_ROOT") == list(W.WEB_ROOT)
    assert [int(x) for x in re.findall(r"\d+", ts.split("export const ASPNET_ERRORS = ")[1].split("]")[0])] == list(W.ASPNET_ERRORS)
    for name in ("SLACK_MS", "UNKNOWN_MS", "FOLLOW_MS", "HOST_CAP", "REQUEST_CAP", "PAGE_CAP"):
        assert int(re.search(rf"export const {name} = ([\d_]+)", ts).group(1).replace("_", "")) == getattr(W, name), name
    # every field and data key the build reads is one the page sends
    py = (ROOT / "backend/services/analysis/webserver.py").read_text(encoding="utf-8")
    stories = (ROOT / "frontend/src/data/stories.ts").read_text(encoding="utf-8")
    fields = set(listed("EXTRA_FIELDS")) | set(re.findall(r"'([^']+)'", stories.split("export const STORY_EVENT_FIELDS")[1].split("] as const")[0]))
    read = set(re.findall(r"\b(?:r|row|process)(?:\.get\(|\[)\"([A-Za-z]+)\"", py))
    assert read <= fields | {"children", "score", "refs"}, sorted(read - fields)
    keys = set(listed("EXTRA_DATA_KEYS"))
    assert set(re.findall(r"(?:_data\((?:r|row)\)|\bdata)\.get\(\"([A-Za-z]+)\"", py)) <= keys
