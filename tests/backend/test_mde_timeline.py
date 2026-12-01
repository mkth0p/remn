"""Microsoft Defender for Endpoint device timeline exports (the portal's and an Advanced Hunting
query's) -> event rows -> the Windows rules. Every device, account, address and hash is invented."""

from __future__ import annotations

import glob
import io
import zipfile
from pathlib import Path

import make_mde
import pytest
import yaml

from services.ingest.pipeline import EvtxSource, detect_evtx_format
from services.parsers import m365, mde
from services.parsers.evtx_parser import Stats
from services.store import rules as R
from services.store.casestore import StoreRegistry
from services.store.writers import EventWriter

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def store(tmp_path):
    reg = StoreRegistry()
    reg.configure(tmp_path / "cases")
    yield reg.get("0d7f3c55-8a51-4d0e-a0b1-6c2a9d3e4f10")
    reg.close_all()


def _read(text: str, dates: m365.DateSetting | None = None) -> tuple[list[dict], Stats]:
    stats = Stats()
    rows = list(m365.iter_records(None, text.encode("utf-8-sig"), mde.FORMAT, stats, include_raw=False, dates=dates))
    return rows, stats


def _by_action(rows: list[dict]) -> dict[str, dict]:
    return {r["operation"]: r for r in rows}


def test_both_exports_are_recognised_and_other_tables_are_not():
    portal = make_mde.portal_csv(make_mde.scenario()).encode()
    hunting = make_mde.hunting_csv(make_mde.scenario()).encode()
    assert m365.detect_format("DeviceTimeline.csv", portal) == mde.FORMAT
    assert m365.detect_format("query.csv", hunting) == mde.FORMAT
    assert detect_evtx_format("export.csv", portal) == mde.FORMAT
    # a hunting query that keeps only a few columns is still a timeline
    assert m365.detect_format("q.csv", b"Timestamp,DeviceName,ActionType,InitiatingProcessFileName\r\n") == mde.FORMAT
    # without an action type, or a device, it is not
    assert m365.detect_format("q.csv", b"Timestamp,DeviceName,FileName,DeviceId\r\n") is None
    assert m365.detect_format("q.csv", b"Timestamp,ActionType,FileName,DeviceId\r\n") is None


def test_each_action_type_becomes_the_event_it_stands_for():
    rows, stats = _read(make_mde.portal_csv(make_mde.scenario()))
    assert len(rows) == 8 and stats.errors == 0
    a = _by_action(rows)

    p = a["ProcessCreated"]
    assert (p["eventId"], p["channel"]) == (1, "Microsoft-Windows-Sysmon/Operational")
    assert p["provider"] == "Microsoft-Windows-Sysmon via Defender for Endpoint"
    assert p["computer"] == "ws-lab-01.example.test" and p["deviceId"] == "0f" * 20
    assert p["image"].endswith("\\powershell.exe") and p["commandLine"].startswith("powershell.exe -nop")
    assert p["parentImage"].endswith("\\WINWORD.EXE") and p["parentCommandLine"].startswith('"WINWORD.EXE"')
    assert (p["subjectDomain"], p["subjectUser"]) == ("lab", "jdoe")
    assert p["data"]["LogonId"] == "0x3e7" and p["data"]["IntegrityLevel"] == "Medium"
    assert p["data"]["Hashes"] == f"SHA1={'A' * 40},MD5={'C' * 32},SHA256={'B' * 64}"
    assert p["tsIso"] == "2026-11-30T09:00:01.100Z"

    n = a["ConnectionSuccess"]
    assert n["eventId"] == 3 and n["initiated"] == "true" and n["protocol"] == "tcp"
    assert (n["sourceIp"], n["destinationIp"], n["destinationPort"]) == ("192.0.2.10", "198.51.100.7", 443)
    assert n["destinationHostname"] == "cdn.bad.example" and n["image"].endswith("\\powershell.exe")

    reg = a["RegistryValueSet"]
    assert reg["eventId"] == 13 and reg["eventType"] == "SetValue"
    assert reg["targetObject"] == "HKU\\S-1-5-21-1000-2000-3000-1104\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDriveUpdate"
    assert reg["details"] == "C:\\Users\\jdoe\\AppData\\Roaming\\odu.exe"

    dns = a["DnsQueryResponse"]
    assert dns["eventId"] == 22 and dns["query"] == "cdn.bad.example" and dns["queryResults"] == "198.51.100.7"
    assert dns["data"]["TypedDetails"] == "DNS responder:192.0.2.53"

    logon = a["LogonSuccess"]
    assert (logon["eventId"], logon["channel"], logon["logonType"]) == (4624, "Security", 3)
    assert logon["targetUser"] == "svc-backup" and logon["ipAddress"] == "192.0.2.77" and logon["workstation"] == "srv-lab-02"
    assert logon["data"]["MdeLogonType"] == "Network" and logon["summary"].startswith("Logon")

    assert a["ImageLoaded"]["eventId"] == 7 and a["ImageLoaded"]["imageLoaded"].endswith("System.Management.Automation.dll")
    access = a["OpenProcessApiCall"]
    assert access["eventId"] == 10 and access["targetImage"].endswith("\\lsass.exe") and access["grantedAccess"] == "0x1010"

    av = a["AntivirusDetection"]
    assert av["eventId"] is None and av["provider"] == "Microsoft Defender for Endpoint" and av["channel"] == "Defender for Endpoint timeline"
    assert av["severityName"] == '["High"]' and av["categoryName"] == '["Malware"]' and av["level"] == 2
    assert av["data"]["AlertIds"] == '["da638000000000000000_1"]' and '"ThreatName"' in av["data"]["AdditionalFields"]
    assert av["image"].endswith("\\powershell.exe") and av["subjectUser"] == "jdoe"


def test_the_hunting_export_gives_the_same_rows():
    portal, _ = _read(make_mde.portal_csv(make_mde.scenario()))
    hunting, _ = _read(make_mde.hunting_csv(make_mde.scenario()))
    keep = ("ts", "eventId", "channel", "computer", "image", "commandLine", "targetObject", "query", "logonType", "recordKey")
    assert [{k: r.get(k) for k in keep} for r in hunting] == [{k: r.get(k) for k in keep} for r in portal]


def test_times_without_a_zone_are_read_in_the_zone_set_and_said_so():
    text = make_mde.portal_csv(make_mde.scenario()[:1])
    rows, stats = _read(text)
    assert rows[0]["tsIso"] == "2026-11-30T09:00:01.100Z"
    assert "read as UTC" in m365.note(m365.counts(stats))
    rows, stats = _read(text, m365.date_setting({"zone": "+01:00"}))
    assert rows[0]["tsIso"] == "2026-11-30T08:00:01.100Z"
    assert "+01:00" in m365.note(m365.counts(stats), m365.date_setting({"zone": "+01:00"}))


def test_a_record_exported_twice_is_read_once(tmp_path):
    text = make_mde.portal_csv(make_mde.scenario())
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("timeline-1.csv", text)
        z.writestr("timeline-2.csv", make_mde.hunting_csv(make_mde.scenario()))
    f = tmp_path / "timelines.zip"
    f.write_bytes(buf.getvalue())
    src = EvtxSource("timelines.zip", str(f), None, str(tmp_path))
    rows = list(src)
    assert len(rows) == 8 and src.stats.duplicates == 8
    assert [m["format"] for m in src.files] == [mde.FORMAT, mde.FORMAT]


def test_a_row_without_an_action_type_is_counted_and_not_read():
    rows, stats = _read(make_mde.portal_csv([{**make_mde.DEVICE, "Event Time": "2026-11-30T09:00:00", "Report Id": "1"}]))
    assert rows == [] and stats.not_read == 1


def test_the_windows_rules_fire_on_the_scenario(store):
    rows, _ = _read(make_mde.portal_csv(make_mde.scenario()))
    w = EventWriter(store, 1)
    for row in rows:
        w.add(row)
    w.flush()
    rules = []
    for path in sorted(glob.glob(str(ROOT / "rules" / "windows" / "*.yaml"))):
        rules += [d for d in yaml.safe_load_all(Path(path).read_text(encoding="utf-8")) if isinstance(d, dict)]
    fired = {r["id"] for r in rules if R.run_rule(store, r, {})}
    assert {
        "win-office-spawns-shell",
        "win-powershell-encoded-command",
        "win-registry-run-key",
        "win-lsass-memory-access",
        "win-sysmon-network-lolbin",
    } <= fired
