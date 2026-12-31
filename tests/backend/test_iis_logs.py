"""IIS logs in the W3C extended format: read by name or by header, one event per request, and the
NemesIIS rules fire on the shapes the exploit leaves in them. Every address, host and token here
is invented for the test."""

from __future__ import annotations

import io
import uuid
import zipfile
from pathlib import Path

import pytest
import yaml

from services.ingest.package import PackageSource
from services.parsers.collection import category, normalize, records, sniff_category
from services.parsers.mail.common import ParseContext
from services.store.casestore import StoreRegistry
from services.store.rules import run_rules
from services.store.writers import EventWriter

RULES = {
    doc["id"]: doc
    for doc in yaml.safe_load_all((Path(__file__).resolve().parents[2] / "rules" / "collection" / "web-server.yaml").read_text(encoding="utf-8"))
    if isinstance(doc, dict)
}
FIELDS = (
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) "
    "sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken"
)
HEADER = f"#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: 2026-12-10 00:00:01\r\n{FIELDS}\r\n"
LS = " "
WINSXS = (
    "/.../.../.../.../.../.../.../.../Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8/default.aspx/?\\..\\..\\.."
)
PAYLOAD = LS.join(
    [
        "/:”,1)",
        "#If+P=0",
        "End+Sub",
        "Shared+Sub+New",
        "Dim+r=HttpContext.Current.Response",
        "r.Write(HttpRuntime.Cache(“c”).ValidationKey)",
        "r.End",
        "End+Sub",
        "Sub+R(__ctrl)",
        "#Const+P=1",
        "#EndIf",
        "'5A1B2C3D" + WINSXS,
    ]
)


def line(stem: str, status: int, query: str = "-", time: str = "12:58:51") -> str:
    return f"2026-12-10 {time} 192.0.2.10 GET {stem} {query} 443 - 198.51.100.7 Mozilla/5.0+(Windows+NT+10.0) - {status} 0 0 316 809 600\r\n"


def parse(tmp_path, body: str, name: str = "W3SVC1/u_ex261210.log"):
    path = tmp_path / "member"
    path.write_bytes(body.encode("utf-8"))
    notes: dict = {}
    return [normalize(raw, name, i, {"host": "WEB01"}) for i, raw in enumerate(records(str(path), name, notes))], notes


def test_an_iis_log_is_known_by_its_name_or_by_its_header():
    assert category("LogFiles/W3SVC1/u_ex261210.log") == "iis"
    assert category("u_ex261210.log") == "iis"
    assert category("logs/W3SVC2/anything.log") == "iis"
    assert category("u_ex261210.csv") is None
    assert sniff_category("renamed.log", HEADER.encode()) == "iis"
    assert sniff_category("no-software-line.log", (FIELDS + "\r\n").encode()) == "iis"
    assert sniff_category("other.log", b"#Fields: date time message\r\n") is None


def test_each_request_is_an_event_in_utc_with_its_columns_on_the_row(tmp_path):
    rows, _notes = parse(tmp_path, HEADER + line("/app/login.aspx", 302, "ReturnUrl=%2f"))
    assert len(rows) == 1
    row = rows[0]
    assert row["recordKind"] == "event" and row["artifactType"] == "iis"
    assert row["ts"] == 1796907531000  # 2026-12-10T12:58:51Z
    assert row["url"] == "/app/login.aspx?ReturnUrl=%2f"
    assert (row["operation"], row["status"], row["ipAddress"], row["destinationIp"], row["destinationPort"]) == (
        "GET",
        "302",
        "198.51.100.7",
        "192.0.2.10",
        "443",
    )
    assert row["computer"] == "WEB01"
    assert row["data"]["cs(User-Agent)"] == "Mozilla/5.0+(Windows+NT+10.0)"
    assert row["data"]["cs-username"] is None
    assert row["summary"].startswith("IIS GET /app/login.aspx?ReturnUrl=%2f -> 302 from 198.51.100.7")


def test_the_columns_follow_the_last_fields_line(tmp_path):
    body = HEADER + line("/a", 200) + "#Fields: date time cs-method cs-uri-stem sc-status\r\n" + "2026-12-10 13:00:00 POST /b 500\r\n"
    rows, _notes = parse(tmp_path, body)
    assert [(r["operation"], r["url"], r["status"]) for r in rows] == [("GET", "/a", "200"), ("POST", "/b", "500")]


def test_a_path_with_spaces_is_read_between_the_columns_either_side(tmp_path):
    rows, notes = parse(tmp_path, HEADER + line("/a b/c d.aspx", 404, "q=1"))
    assert rows[0]["path"] == "/a b/c d.aspx"
    assert rows[0]["query"] == "q=1" and rows[0]["status"] == "404" and rows[0]["ipAddress"] == "198.51.100.7"
    assert notes["iisSpacedPaths"] == 1


def test_a_line_separator_in_the_path_does_not_cut_the_request(tmp_path):
    rows, _notes = parse(tmp_path, HEADER + line(PAYLOAD, 200, "x"))
    assert len(rows) == 1
    assert "Shared+Sub+New" in rows[0]["path"] and rows[0]["status"] == "200" and rows[0]["query"] == "x"


def test_a_zipped_folder_of_iis_logs_is_read_as_iis_requests(tmp_path):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("Logs WEB01/u_ex261210.log", HEADER + line("/", 200) + line(PAYLOAD, 200, "x"))
        z.writestr("Logs WEB01/renamed.log", HEADER + line("/", 404))
    source = PackageSource("logs.zip", None, out.getvalue(), str(tmp_path), ParseContext(analyze_attachments=False))
    rows = [r for r in source if r.get("type") == "event"]
    assert len(rows) == 3 and {r["artifactType"] for r in rows} == {"iis"}
    assert {f["name"]: f["status"] for f in source.files} == {"Logs WEB01/u_ex261210.log": "parsed", "Logs WEB01/renamed.log": "parsed"}


@pytest.fixture
def store(tmp_path):
    registry = StoreRegistry()
    registry.configure(tmp_path / "cases")
    yield registry.get(str(uuid.uuid4()))
    registry.close_all()


def fire(store, rows):
    writer = EventWriter(store, 1)
    for i, row in enumerate(rows, 1):
        writer.add({**row, "id": i})
    writer.flush()
    out = run_rules(store, list(RULES.values()), {})
    assert not out["errors"], out["errors"]
    return out["findings"]


def test_the_nemesiis_rules_part_the_request_that_ran_from_the_search_before_it(tmp_path, store):
    body = (
        HEADER
        + line("/default.aspx", 200)
        + line("/:\u201d,1)" + WINSXS.replace("15713.0", "15806.0"), 404, "x", "12:58:33")
        + line(PAYLOAD, 200, "x")
        + line("/../../Windows/win.ini", 404)
    )
    rows, _notes = parse(tmp_path, body)
    found = {f["ruleId"]: f for f in fire(store, rows)}
    assert set(found) == {"collection-iis-nemesiis-success", "collection-iis-nemesiis-attempt"}
    assert found["collection-iis-nemesiis-success"]["severity"] == "critical"
    assert found["collection-iis-nemesiis-attempt"]["severity"] == "high"
